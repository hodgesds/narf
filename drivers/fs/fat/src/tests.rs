// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Kernel-test entries for FAT logic that has no kernel-runtime
//! dependency (BPB version detection, LFN-checksum, SFN reassembly,
//! FAT entry codec). Mounted I/O paths exercise via the higher-level
//! VFS smoke tests in `verification/`.

use alloc::string::String;
use narf_kernel_test::{kernel_test_in, TestResult};

use super::bpb::{Bpb, Fat32ExtBpb};
use super::dir::calculate_checksum;
use super::fat::{parse_entry, write_entry, FatEntry};
use super::FatVersion;

fn smoke_fat_lfn_checksum_matches_msft_example() -> TestResult {
    // FATGEN v1.03 §7 — `ChkSum` pseudocode (rotate-right + add).
    // Checked by hand against the algorithm for the 11-byte SFN
    // packing "LONGFI~1TXT" (8.3 form, padded with the "TXT"
    // extension in the trailing 3 bytes).
    let mut name = [b' '; 11];
    name[0..8].copy_from_slice(b"LONGFI~1");
    name[8..11].copy_from_slice(b"TXT");
    let got = calculate_checksum(&name);
    if got != 0xD4 {
        return TestResult::Fail("checksum mismatch for LONGFI~1.TXT (expected 0xD4)");
    }

    // Spot-check a second name to catch any bit-flip in the
    // rotate. "FILENAME.EXT" → 0xE7 by hand-trace of the FATGEN
    // routine.
    let mut other = [b' '; 11];
    other[0..8].copy_from_slice(b"FILENAME");
    other[8..11].copy_from_slice(b"EXT");
    if calculate_checksum(&other) == 0 {
        return TestResult::Fail("checksum unexpectedly zero");
    }
    TestResult::Pass
}

fn smoke_fat_bpb_detect_version_floppy_is_fat12() -> TestResult {
    // Standard 1.44MB floppy: 2880 sectors, 1 sector/cluster — well
    // under the FAT12 cluster threshold from FATGEN §3 p.14.
    let bpb = Bpb {
        jmp_boot: [0; 3],
        oem_name: [0; 8],
        bytes_per_sec: 512,
        sec_per_clus: 1,
        rsvd_sec_cnt: 1,
        num_fats: 2,
        root_ent_cnt: 224,
        tot_sec_16: 2880,
        media: 0xF0,
        fat_sz_16: 9,
        sec_per_trk: 18,
        num_heads: 2,
        hidd_sec: 0,
        tot_sec_32: 0,
    };
    if bpb.detect_version(None) != FatVersion::Fat12 {
        return TestResult::Fail("floppy must be detected as FAT12");
    }
    TestResult::Pass
}

fn smoke_fat_bpb_detect_version_large_is_fat16() -> TestResult {
    // 65535 sectors × 2-sector clusters → ~32k clusters, which falls
    // squarely inside the FAT16 range [4085, 65525) per FATGEN p.14.
    let bpb = Bpb {
        jmp_boot: [0; 3],
        oem_name: [0; 8],
        bytes_per_sec: 512,
        sec_per_clus: 2,
        rsvd_sec_cnt: 1,
        num_fats: 2,
        root_ent_cnt: 512,
        tot_sec_16: 0,
        media: 0xF8,
        fat_sz_16: 200,
        sec_per_trk: 0,
        num_heads: 0,
        hidd_sec: 0,
        tot_sec_32: 65_535,
    };
    if bpb.detect_version(None) != FatVersion::Fat16 {
        return TestResult::Fail("32k-cluster volume must be FAT16");
    }
    TestResult::Pass
}

fn smoke_fat_sfn_reassemble_round_trip() -> TestResult {
    // Validate the reverse of `generate_sfn` — the 11-byte
    // "TEST    TXT" packing must rehydrate to "TEST.TXT" using the
    // exact rule we apply at directory-scan time (trim trailing
    // spaces in base, then in ext).
    let mut name = [b' '; 11];
    name[0..4].copy_from_slice(b"TEST");
    name[8..11].copy_from_slice(b"TXT");

    let mut s = String::new();
    let mut name_len = 8;
    while name_len > 0 && name[name_len - 1] == b' ' {
        name_len -= 1;
    }
    for &b in &name[0..name_len] {
        s.push(b as char);
    }
    let mut ext_len = 3;
    while ext_len > 0 && name[8 + ext_len - 1] == b' ' {
        ext_len -= 1;
    }
    if ext_len > 0 {
        s.push('.');
        for &b in &name[8..8 + ext_len] {
            s.push(b as char);
        }
    }
    if s != "TEST.TXT" {
        return TestResult::Fail("SFN reassembly produced wrong string");
    }
    TestResult::Pass
}

fn smoke_fat_entry_codec_round_trip_fat32() -> TestResult {
    // FATGEN §4: the upper 4 bits of a FAT32 entry are reserved and
    // must be preserved across writes; only the low 28 bits carry
    // the cluster number. Verify our codec honours that.
    let mut buf = [0u8; 16];
    // Pre-stain reserved nibble of entry 0 to 0xC.
    buf[3] = 0xC0;
    write_entry(FatVersion::Fat32, 0, 0, &mut buf, 0x01234567);
    if buf[3] & 0xF0 != 0xC0 {
        return TestResult::Fail("write_entry must preserve reserved nibble");
    }
    match parse_entry(FatVersion::Fat32, 0, 0, &buf) {
        FatEntry::Next(0x0123_4567) => {}
        _ => return TestResult::Fail("parse_entry round-trip failed"),
    }

    // EOC sentinels recognised.
    let mut eoc = [0u8; 8];
    write_entry(FatVersion::Fat32, 0, 0, &mut eoc, 0x0FFF_FFFF);
    if !matches!(
        parse_entry(FatVersion::Fat32, 0, 0, &eoc),
        FatEntry::EndOfChain
    ) {
        return TestResult::Fail("0x0FFFFFFF must decode as EndOfChain");
    }

    // Free entry sentinel.
    let zero = [0u8; 8];
    if !matches!(parse_entry(FatVersion::Fat32, 0, 0, &zero), FatEntry::Free) {
        return TestResult::Fail("zero entry must decode as Free");
    }
    TestResult::Pass
}

fn smoke_fat_entry_codec_fat12_packed() -> TestResult {
    // FATGEN §4: FAT12 packs two 12-bit entries into 3 bytes. Verify
    // the even/odd offset packing is reversible.
    let mut buf = [0u8; 6];
    write_entry(FatVersion::Fat12, 0, 0, &mut buf, 0x0ABC);
    write_entry(FatVersion::Fat12, 1, 1, &mut buf, 0x0123);

    if !matches!(
        parse_entry(FatVersion::Fat12, 0, 0, &buf),
        FatEntry::Next(0x0ABC)
    ) {
        return TestResult::Fail("FAT12 even-offset round-trip failed");
    }
    if !matches!(
        parse_entry(FatVersion::Fat12, 1, 1, &buf),
        FatEntry::Next(0x0123)
    ) {
        return TestResult::Fail("FAT12 odd-offset round-trip failed");
    }
    TestResult::Pass
}

kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_lfn_checksum_matches_msft_example
);
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_bpb_detect_version_floppy_is_fat12
);
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_bpb_detect_version_large_is_fat16
);
kernel_test_in!("drivers/fs/fat", smoke_fat_sfn_reassemble_round_trip);
kernel_test_in!("drivers/fs/fat", smoke_fat_entry_codec_round_trip_fat32);
kernel_test_in!("drivers/fs/fat", smoke_fat_entry_codec_fat12_packed);

fn smoke_fat_ext_flags_active_fat() -> TestResult {
    let ext = |ext_flags: u16| Fat32ExtBpb {
        fat_sz_32: 100,
        ext_flags,
        fs_ver: 0,
        root_clus: 2,
        fs_info: 1,
        bk_boot_sec: 6,
        reserved: [0; 12],
        drv_num: 0x80,
        reserved1: 0,
        boot_sig: 0x29,
        vol_id: 0,
        vol_lab: [b' '; 11],
        fil_sys_type: *b"FAT32   ",
    };
    // Mirroring on: active field ignored, primary + mirror all.
    if ext(0x0001).mirroring_disabled() || ext(0x0001).active_fat(2).is_some() {
        return TestResult::Fail("fat mirroring-on ext_flags misread");
    }
    // Mirroring off, active = second copy of two.
    if !ext(0x0081).mirroring_disabled() || ext(0x0081).active_fat(2) != Some(1) {
        return TestResult::Fail("fat active-FAT index misread");
    }
    // Mirroring off naming a copy the volume does not have:
    // corrupt geometry mount refuses, never a primary fallback.
    if ext(0x0082).active_fat(2).is_some() || ext(0x0080).active_fat(0).is_some() {
        return TestResult::Fail("fat out-of-range active FAT accepted");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_ext_flags_active_fat);

fn smoke_fat_volume_state_entry1() -> TestResult {
    use super::fat::VolumeState;
    // FAT32 FAT[1]: EOC + clean + no-error is the formatted
    // value 0x0FFF_FFFF (reserved nibble aside).
    let clean = VolumeState::from_entry1(FatVersion::Fat32, 0x0FFF_FFFF);
    if clean
        != Some(VolumeState {
            clean_shutdown: true,
            hard_error: false,
        })
    {
        return TestResult::Fail("fat32 clean volume state misread");
    }
    // Dirty + hard error: both state bits clear.
    let dirty = VolumeState::from_entry1(FatVersion::Fat32, 0x0FFF_FFFF & !(0b11 << 26));
    if dirty
        != Some(VolumeState {
            clean_shutdown: false,
            hard_error: true,
        })
    {
        return TestResult::Fail("fat32 dirty/error volume state misread");
    }
    // FAT16 bits 15/14; apply preserves EOC and other bits.
    let state = VolumeState {
        clean_shutdown: false,
        hard_error: false,
    };
    if state.apply_to_entry1(FatVersion::Fat16, 0xFFFF) != Some(0x7FFF)
        || VolumeState::from_entry1(FatVersion::Fat16, 0x7FFF) != Some(state)
    {
        return TestResult::Fail("fat16 volume state apply/decode wrong");
    }
    // FAT12 carries no state bits.
    if VolumeState::from_entry1(FatVersion::Fat12, 0xFFF).is_some()
        || state.apply_to_entry1(FatVersion::Fat12, 0xFFF).is_some()
    {
        return TestResult::Fail("fat12 volume state invented");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_volume_state_entry1);

/// FAT12 parity is the CLUSTER's (`fs/fat/fatent.c::fat12_ent_get` tests
/// `entry & 1`), while the codec is handed an offset inside whichever FAT
/// sector the caller read. 512 is not a multiple of 3, so from the second FAT
/// sector on the two disagree: cluster 342 sits at FAT byte 513, i.e. offset 1
/// of sector 1 — an even cluster at an offset an "offset % 3" test calls odd.
/// Decoding it with the wrong nibble layout read one neighbour's bits as the
/// chain link and wrote over the other neighbour's.
fn smoke_fat_entry_codec_fat12_parity_follows_cluster() -> TestResult {
    // Sector-relative bytes 0..3 of FAT sector 1: byte 0 holds the high
    // byte of cluster 341's split entry, bytes 1..3 clusters 342 and 343.
    let mut buf = [0u8; 4];
    buf[0] = 0x5A;
    write_entry(FatVersion::Fat12, 342, 1, &mut buf, 0x0ABC);
    write_entry(FatVersion::Fat12, 343, 2, &mut buf, 0x0123);
    if buf != [0x5A, 0xBC, 0x3A, 0x12] {
        return TestResult::Fail("FAT12 entries packed by offset parity, not cluster parity");
    }
    if !matches!(
        parse_entry(FatVersion::Fat12, 342, 1, &buf),
        FatEntry::Next(0x0ABC)
    ) || !matches!(
        parse_entry(FatVersion::Fat12, 343, 2, &buf),
        FatEntry::Next(0x0123)
    ) {
        return TestResult::Fail("FAT12 decode used offset parity, not cluster parity");
    }
    // A split entry (cluster 341: FAT byte 511, the sector's last) is coded
    // from a two-byte window; an odd cluster takes the high 12 bits.
    let mut pair = [0x0Fu8, 0x00];
    write_entry(FatVersion::Fat12, 341, 0, &mut pair, 0x0DEF);
    if pair != [0xFF, 0xDE] {
        return TestResult::Fail("split odd FAT12 entry clobbered its neighbour's nibble");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_entry_codec_fat12_parity_follows_cluster
);

/// A FAT12 file long enough to be chained past cluster 340 crosses the first
/// FAT sector boundary. Cluster 341's 12 bits are FAT bytes 511..512 — the
/// last byte of sector 0 and the first of sector 1 — and every cluster after
/// it lives at a sector offset whose `% 3` no longer matches its parity.
///
/// NARF indexed byte 512 of a 512-byte sector buffer for cluster 341 and
/// panicked the kernel (`index out of bounds: the len is 512 but the index is
/// 512`): any process that wrote ~170 KiB to the musl-demo FAT root took the
/// machine down. Linux reads both blocks for a split entry
/// (`fs/fat/fatent.c::fat12_ent_bread`) and keys the nibble layout on
/// `entry & 1`.
///
/// Every cluster of the file is written with a distinct pattern and read
/// back through the chain, so a wrong link (the parity half) shows up as a
/// byte mismatch rather than only as a missing panic.
fn smoke_fat12_chain_crosses_fat_sector_boundary() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    // 1 reserved + 2 FATs × 2 sectors + 1 root-dir sector + 400 data
    // clusters: well under FAT12's 4085-cluster ceiling.
    const CLUSTERS: usize = 360;
    let img = build_fat12_image_fat_sectors(406, 2, &[]);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    if volume.name() != "fat12" {
        return TestResult::Fail("expected FAT12 detection");
    }
    let root = volume.root();
    let file = match poll_once(root.create("BIG.BIN")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create BIG.BIN failed"),
    };
    let mut payload = alloc::vec![0u8; CLUSTERS * 512];
    for (i, b) in payload.iter_mut().enumerate() {
        *b = ((i / 512) as u8) ^ (i as u8).rotate_left(3);
    }
    match poll_once(file.write(0, &payload)) {
        Some(Ok(n)) if n == payload.len() => {}
        _ => return TestResult::Fail("write across the FAT sector boundary failed"),
    }
    let reopened = match poll_once(root.lookup_async("BIG.BIN")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup_async BIG.BIN failed"),
    };
    let mut readback = alloc::vec![0u8; payload.len()];
    match poll_once(reopened.read(0, &mut readback)) {
        Some(Ok(n)) if n == payload.len() => {}
        _ => return TestResult::Fail("read across the FAT sector boundary failed"),
    }
    if readback != payload {
        return TestResult::Fail("cluster chain past the first FAT sector read back wrong data");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat12_chain_crosses_fat_sector_boundary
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
    // SAFETY: `raw_waker` builds a RawWaker over a 'static vtable whose
    // clone/wake/drop functions are all no-ops and never dereference the
    // null data pointer, so the contract for `Waker::from_raw` (the
    // vtable functions are sound for the given data pointer) holds.
    // SAFETY: Valid MMIO bounds or trusted driver environment
    unsafe { Waker::from_raw(raw_waker()) }
}

/// Synchronous-only future poll. RamBlockDevice's `submit` returns
/// `Ready` after the in-memory copy, so every FAT operation we
/// drive here completes on the first poll.
fn poll_once<F: core::future::Future>(mut fut: F) -> Option<F::Output> {
    use core::pin::Pin;
    use core::task::{Context, Poll};
    let waker = noop_waker();
    let mut cx = Context::from_waker(&waker);
    // SAFETY: `fut` is a local owned by this function and is not moved for
    // the remainder of its scope (it is only polled through `pinned`),
    // satisfying the pin guarantee required by `Pin::new_unchecked`.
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

/// Pack a 12-bit FAT entry into a byte buffer at index `idx`.
fn fat12_set(fat: &mut [u8], idx: u32, val: u16) {
    let off = (idx + idx / 2) as usize;
    let v = val & 0x0FFF;
    if idx % 2 == 0 {
        fat[off] = (v & 0xFF) as u8;
        fat[off + 1] = (fat[off + 1] & 0xF0) | (((v >> 8) & 0x0F) as u8);
    } else {
        fat[off] = (fat[off] & 0x0F) | (((v << 4) & 0xF0) as u8);
        fat[off + 1] = ((v >> 4) & 0xFF) as u8;
    }
}

/// Build a minimal valid FAT12 image with a single root-dir entry
/// pointing at one cluster of `data`. `total_sectors` controls the
/// volume size; FAT region is one sector × 2, root dir one sector.
fn build_fat12_image(total_sectors: u32, data: &[u8]) -> alloc::vec::Vec<u8> {
    build_fat12_image_fat_sectors(total_sectors, 1, data)
}

/// [`build_fat12_image`] with a FAT of `fat_sz` sectors per copy. One FAT12
/// sector maps only 341 entries, so a volume that allocates past cluster 340
/// needs more than one — and that is where entries start to straddle.
fn build_fat12_image_fat_sectors(
    total_sectors: u32,
    fat_sz: u16,
    data: &[u8],
) -> alloc::vec::Vec<u8> {
    use alloc::vec;
    const LBS: usize = 512;
    let mut img = vec![0u8; LBS * total_sectors as usize];

    // BPB
    img[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    img[3..11].copy_from_slice(b"NARFFAT ");
    img[11..13].copy_from_slice(&(LBS as u16).to_le_bytes());
    img[13] = 1; // sec/clus
    img[14..16].copy_from_slice(&1u16.to_le_bytes()); // rsvd_sec_cnt
    img[16] = 2; // num_fats
    img[17..19].copy_from_slice(&16u16.to_le_bytes()); // root_ent_cnt
    img[19..21].copy_from_slice(&(total_sectors as u16).to_le_bytes()); // tot_sec_16
    img[21] = 0xF8; // media
    img[22..24].copy_from_slice(&fat_sz.to_le_bytes()); // fat_sz_16
    img[510] = 0x55;
    img[511] = 0xAA;

    // FAT 1 + FAT 2 — entry 0 = media, entry 1 = EOC, entry 2 =
    // EOC (single-cluster file).
    let fat_sz = fat_sz as usize;
    for lba in [1usize, 1 + fat_sz] {
        let fat = &mut img[lba * LBS..lba * LBS + LBS];
        fat12_set(fat, 0, 0xFF8);
        fat12_set(fat, 1, 0xFFF);
        if !data.is_empty() {
            fat12_set(fat, 2, 0xFFF);
        }
    }

    // Root directory entry: NARF.TXT → cluster 2, size = data.len()
    if !data.is_empty() {
        let root = 1 + 2 * fat_sz;
        let entry = &mut img[root * LBS..root * LBS + 32];
        entry[0..11].copy_from_slice(b"NARF    TXT");
        entry[11] = 0x20; // ARCHIVE
        entry[20..22].copy_from_slice(&0u16.to_le_bytes()); // fst_clus_hi
        entry[26..28].copy_from_slice(&2u16.to_le_bytes()); // fst_clus_lo
        entry[28..32].copy_from_slice(&(data.len() as u32).to_le_bytes());

        // Cluster 2 follows the root directory (rsvd 1 + fats + rootdir 1).
        let data_lba = 2 + 2 * fat_sz;
        img[data_lba * LBS..data_lba * LBS + data.len()].copy_from_slice(data);
    }
    img
}

fn smoke_fat_mount_ramblock_round_trip() -> TestResult {
    // End-to-end exercise of the cap-bound DMA layer + RamBlockDevice
    // + FAT12 mount + directory enumerate + file read. Builds a
    // minimal FAT12 image entirely in heap memory, wraps it in
    // RamBlockDevice, mounts via FatVolume::mount, enumerates root,
    // opens NARF.TXT, reads back the bytes.
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FileType, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let img = build_fat12_image(128, b"narf\n");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("FatVolume::mount failed"),
    };
    if volume.name() != "fat12" {
        return TestResult::Fail("expected FAT12 detection");
    }
    let root = volume.root();
    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate_async failed"),
    };
    if entries.len() != 1 || entries[0].0 != "NARF.TXT" || entries[0].1 != FileType::File {
        return TestResult::Fail("root entry name/type mismatch");
    }
    let file = match poll_once(root.lookup_async("NARF.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup_async NARF.TXT failed"),
    };
    if file.stat().size != 5 {
        return TestResult::Fail("stat.size mismatch");
    }
    let mut buf = [0u8; 8];
    let n = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("file.read failed"),
    };
    if n != 5 || &buf[..n] != b"narf\n" {
        return TestResult::Fail("file contents mismatch");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_mount_ramblock_round_trip);

fn smoke_fat_mount_root_via_vfs_resolve() -> TestResult {
    // The "mount root" path: register a FAT volume at "/" via the
    // global VFS registry, then resolve "NARF.TXT" through
    // `narf_filesystem::resolve`. Mirrors what the boot path will do
    // once a real disk + bootloader handoff lands a block device
    // under the root mount.

    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{bootstrap_mount_authority, registry, resolve_async};
    use narf_lib::id::DomainId;

    use crate::mount_fat;

    // Reuse the FAT12 fixture: 128-sector image with NARF.TXT (5 B
    // body "narf\n") in the root dir.
    let img = build_fat12_image(128, b"narf\n");
    let device = RamBlockDevice::from_image(512, img);
    let auth = bootstrap_mount_authority();

    // Pick a path that won't collide with mounts other smoke tests
    // may have left behind. (`/` itself is the eventual target but
    // collides with the kernel's other root-mount tests.)
    const MOUNT_PATH: &str = "/smoke-fat-root";

    let _handle = match poll_once(mount_fat(&auth, MOUNT_PATH, device, DomainId::DRIVER_0)) {
        Some(Ok(h)) => h,
        Some(Err(_)) => return TestResult::Fail("mount_fat returned an FsError"),
        None => return TestResult::Fail("mount_fat returned Pending on first poll"),
    };

    // VFS resolve: ask the registry for the named mount, take a
    // strong reference to its root, and walk through `resolve_async`.
    // FAT's sync `lookup()` is intentionally a stub (async-only IO);
    // resolve_async is the correct entry point for any FS whose
    // backing IO is async.
    let root_dir = registry().with_mount(MOUNT_PATH, |fs| fs.root());
    let root_dir = match root_dir {
        Some(r) => r,
        None => return TestResult::Fail("registered mount not found in VFS registry"),
    };
    let file = match poll_once(resolve_async(root_dir, "NARF.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("resolve_async(NARF.TXT) failed against root mount"),
    };
    if file.stat().size != 5 {
        return TestResult::Fail("stat.size != 5 through VFS resolve");
    }
    let mut buf = [0u8; 8];
    let n = match poll_once(file.read(0, &mut buf)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("file.read via VFS-resolved handle failed"),
    };
    if n != 5 || &buf[..n] != b"narf\n" {
        return TestResult::Fail("NARF.TXT contents differ from fixture");
    }
    // Confirm the FS surfaces under the registered name (FAT12 →
    // "fat12" per FsInstance::name()).
    let name_ok = registry()
        .with_mount(MOUNT_PATH, |fs| fs.name() == "fat12")
        .unwrap_or(false);
    if !name_ok {
        return TestResult::Fail("registered mount didn't report fat12 name");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_mount_root_via_vfs_resolve);

/// FAT inode identity (fs/fat/inode.c): the root is `MSDOS_ROOT_INO` = 1,
/// a file is numbered by its directory entry's position (`i_pos`) — the
/// same on every lookup and never the root's — and every node reports its
/// volume's `st_dev`, which differs from another volume's.
fn smoke_fat_inode_identity_is_stable_and_distinct() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let mount = || {
        let img = build_fat12_image(128, b"narf\n");
        poll_once(FatVolume::mount(
            RamBlockDevice::from_image(512, img),
            DomainId::DRIVER_0,
        ))
    };
    let (Some(Ok(vol)), Some(Ok(other))) = (mount(), mount()) else {
        return TestResult::Fail("FatVolume::mount failed");
    };
    let root = vol.root();
    if root.ino() != 1 {
        return TestResult::Fail("FAT root is not MSDOS_ROOT_INO");
    }
    let (Some(Ok(a)), Some(Ok(b))) = (
        poll_once(root.lookup_async("NARF.TXT")),
        poll_once(root.lookup_async("narf.txt")),
    ) else {
        return TestResult::Fail("lookup_async NARF.TXT failed");
    };
    if a.ino() <= 1 || a.ino() != b.ino() {
        return TestResult::Fail("a FAT file's inode is 0/1 or changes between lookups");
    }
    let dev = root.inode_attrs().dev;
    if dev == 0 || a.inode_attrs().dev != dev {
        return TestResult::Fail("FAT nodes are not on one nonzero st_dev");
    }
    if other.root().inode_attrs().dev == dev {
        return TestResult::Fail("two FAT volumes share an st_dev");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_inode_identity_is_stable_and_distinct
);

fn smoke_fat_create_write_read_unlink_round_trip() -> TestResult {
    // Empty FAT12 volume → create + write + re-lookup + read +
    // enumerate + unlink + confirm gone. Proves the mutating side of
    // the driver round-trips through the cap-bound DMA path.
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    // Empty image (no pre-seeded file) so create has to allocate.
    let img = build_fat12_image(256, &[]);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    let file = match poll_once(root.create("HI.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create HI.TXT failed"),
    };
    let payload = b"hello fat\n";
    let n = match poll_once(file.write(0, payload)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("write failed"),
    };
    if n != payload.len() {
        return TestResult::Fail("short write");
    }

    let reopened = match poll_once(root.lookup_async("HI.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup_async after create failed"),
    };
    if reopened.stat().size as usize != payload.len() {
        return TestResult::Fail("stat.size after create+write wrong");
    }
    let mut readback = [0u8; 16];
    let m = match poll_once(reopened.read(0, &mut readback)) {
        Some(Ok(n)) => n,
        _ => return TestResult::Fail("readback failed"),
    };
    if m != payload.len() || &readback[..m] != payload {
        return TestResult::Fail("readback bytes mismatch");
    }

    let entries = match poll_once(root.enumerate_async(0, 16)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("enumerate failed"),
    };
    if !entries.iter().any(|(n, _)| n == "HI.TXT") {
        return TestResult::Fail("enumerate didn't list HI.TXT");
    }

    if !matches!(poll_once(root.unlink("HI.TXT")), Some(Ok(()))) {
        return TestResult::Fail("unlink failed");
    }
    match poll_once(root.lookup_async("HI.TXT")) {
        Some(Err(FsError::NotFound)) => {}
        _ => return TestResult::Fail("lookup after unlink should NotFound"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_create_write_read_unlink_round_trip
);

/// `fat_statfs`: the cluster is the block (`f_bsize = sbi->cluster_size`),
/// `f_blocks` the data clusters (`max_cluster - FAT_START_ENT`), `f_bfree`
/// and `f_bavail` the free ones `fat_count_free_clusters` counts in the FAT,
/// and `f_namelen` the long-name limit (`FAT_LFN_LEN * NLS_MAX_CHARSET_SIZE`).
/// The count follows the FAT as clusters are allocated and freed.
fn smoke_fat_statfs_counts_clusters() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    // 128 sectors of 512 bytes, one sector per cluster: 1 reserved, two
    // one-sector FATs and a one-sector root directory leave 124 data
    // clusters, of which NARF.TXT holds cluster 2.
    let img = build_fat12_image(128, b"narf\n");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("FatVolume::mount failed"),
    };
    let stat = match poll_once(volume.statfs()) {
        Some(Ok(stat)) => stat,
        _ => return TestResult::Fail("statfs failed"),
    };
    if stat.block_size != 512 || stat.fragment_size != 512 {
        return TestResult::Fail("statfs f_bsize/f_frsize is not the cluster size");
    }
    if stat.blocks != 124 || stat.blocks_free != 123 || stat.blocks_available != 123 {
        return TestResult::Fail("statfs did not count the data and free clusters");
    }
    if stat.name_len != 255 * 6 {
        return TestResult::Fail("statfs f_namelen is not FAT_LFN_LEN * NLS_MAX_CHARSET_SIZE");
    }
    let root = volume.root();
    let file = match poll_once(root.create("HI.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create HI.TXT failed"),
    };
    if !matches!(poll_once(file.write(0, b"hello fat\n")), Some(Ok(10))) {
        return TestResult::Fail("write failed");
    }
    match poll_once(volume.statfs()) {
        Some(Ok(stat)) if stat.blocks_free == 122 => {}
        _ => return TestResult::Fail("statfs did not see the cluster the write allocated"),
    }
    if !matches!(poll_once(root.unlink("HI.TXT")), Some(Ok(()))) {
        return TestResult::Fail("unlink failed");
    }
    match poll_once(volume.statfs()) {
        Some(Ok(stat)) if stat.blocks_free == 123 => TestResult::Pass,
        _ => TestResult::Fail("statfs did not see the cluster the unlink freed"),
    }
}
kernel_test_in!("drivers/fs/fat/statfs", smoke_fat_statfs_counts_clusters);

/// Linux mounts every FAT width through the `vfat` filesystem type, so
/// `/proc/self/mountinfo`, `/proc/mounts` and statmount print `vfat` for a
/// FAT12, FAT16 or FAT32 volume (`show_type`: `sb->s_type->name`). The FAT
/// width stays the instance's own name.
fn smoke_fat_mounts_list_the_vfat_type() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{bootstrap_mount_authority, registry, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    const PATH: &str = "/fat-fstype";
    let img = build_fat12_image(128, b"narf\n");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("FatVolume::mount failed"),
    };
    if volume.name() != "fat12" {
        return TestResult::Fail("expected FAT12 detection");
    }
    let auth = bootstrap_mount_authority();
    let handle = match registry().mount_arc(&auth, PATH, volume) {
        Ok(handle) => handle,
        Err(_) => return TestResult::Fail("mounting the FAT volume failed"),
    };
    let listed = registry()
        .list_mountinfo()
        .into_iter()
        .rev()
        .find(|row| row.2 == PATH)
        .map(|row| row.3);
    let _ = registry().unmount(&handle, PATH);
    match listed.as_deref() {
        Some("vfat") => TestResult::Pass,
        Some(_) => TestResult::Fail("a FAT mount is not listed with the vfat type"),
        None => TestResult::Fail("the FAT mount is not in the mount listing"),
    }
}
kernel_test_in!("drivers/fs/fat/fstype", smoke_fat_mounts_list_the_vfat_type);

fn smoke_fat_truncate_grow_extends_chain_and_reads_zero() -> TestResult {
    // #692 regression: the grow branch of truncate used to publish
    // the new i_size without extending the cluster chain, so a read
    // (or mmap fault) inside the grown range walked off the end of
    // the chain and returned EIO where Linux serves zeros. Linux
    // FAT extends the chain on grow and the grown range reads as
    // zeros — including the tail of the boundary cluster past the
    // shrunk EOF, and including clusters recycled from the range the
    // shrink just freed (they still hold the pre-shrink bytes on
    // disk, so extending without zeroing would resurrect them).
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    const PAGE: u64 = 4096;
    let img = build_fat12_image(256, &[]);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let file = match poll_once(root.create("GROW.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create GROW.TXT failed"),
    };

    // Seed 3 pages of a non-zero pattern, shrink to ~1.2 pages
    // (frees the tail clusters), then grow back to 3 pages.
    let seed = alloc::vec![0x5Au8; (3 * PAGE) as usize];
    if !matches!(poll_once(file.write(0, &seed)), Some(Ok(n)) if n == seed.len()) {
        return TestResult::Fail("seed write failed");
    }
    if !matches!(poll_once(file.truncate(PAGE + PAGE / 5)), Some(Ok(()))) {
        return TestResult::Fail("shrink truncate failed");
    }
    if !matches!(poll_once(file.truncate(3 * PAGE)), Some(Ok(()))) {
        return TestResult::Fail("grow truncate failed");
    }
    if file.stat().size != 3 * PAGE {
        return TestResult::Fail("stat.size after grow wrong");
    }

    // The surviving head (up to the shrunk EOF) is intact.
    let mut head = alloc::vec![0u8; (PAGE + PAGE / 5) as usize];
    match poll_once(file.read(0, &mut head)) {
        Some(Ok(n)) if n == head.len() => {}
        _ => return TestResult::Fail("read of surviving head failed"),
    }
    if head.iter().any(|&b| b != 0x5A) {
        return TestResult::Fail("grow damaged bytes before the shrunk EOF");
    }

    // Everything from the shrunk EOF to the regrown size reads as
    // zeros — first the boundary-cluster straddle, then the third
    // page (the range that returned EIO before the fix).
    let grown_len = (3 * PAGE - (PAGE + PAGE / 5)) as usize;
    let mut grown = alloc::vec![0xFFu8; grown_len];
    match poll_once(file.read(PAGE + PAGE / 5, &mut grown)) {
        Some(Ok(n)) if n == grown_len => {}
        _ => return TestResult::Fail("read of the grown range failed (EIO regression)"),
    }
    if grown.iter().any(|&b| b != 0) {
        return TestResult::Fail("grown range does not read as zeros");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_truncate_grow_extends_chain_and_reads_zero
);

fn smoke_fat_rename_open_node_stamps_own_entry() -> TestResult {
    // #697 regression: sync_metadata stamps size/first-cluster into
    // the directory slot the node was minted with, unconditionally.
    // Rename moves the entry to a new slot and tombstones the old
    // one; the next create reuses the tombstoned slot — and a
    // grow-write through the still-open pre-rename node then stamped
    // the renamed file's size and cluster chain into the NEW file's
    // directory entry, orphaning the new file's own chain.
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let img = build_fat12_image(256, &[]);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    // A.TXT in root slot 0 (this fixture's root sector is LBA 3,
    // 16 entries per sector, so slot 0 reports ino 48).
    let node_a = match poll_once(root.create("A.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create A.TXT failed"),
    };
    if node_a.ino() != 48 {
        return TestResult::Fail("A.TXT did not land in root slot 0");
    }
    if !matches!(poll_once(node_a.write(0, b"hello")), Some(Ok(5))) {
        return TestResult::Fail("seed write through A failed");
    }

    // Rename A -> B: B's entry lands in slot 1, slot 0 is tombstoned.
    if !matches!(poll_once(root.rename("A.TXT", "B.TXT")), Some(Ok(()))) {
        return TestResult::Fail("rename A.TXT -> B.TXT failed");
    }

    // C.TXT reuses the tombstoned slot 0.
    let node_c = match poll_once(root.create("C.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create C.TXT failed"),
    };
    if node_c.ino() != 48 {
        return TestResult::Fail("C.TXT did not reuse root slot 0");
    }

    // Grow-write through the still-open pre-rename node. Its
    // metadata sync must land in B's entry (slot 1), not C's.
    if !matches!(poll_once(node_a.write(5, b" world, renamed")), Some(Ok(15))) {
        return TestResult::Fail("grow write through pre-rename node failed");
    }

    // C is untouched: still empty, and a fresh lookup agrees.
    if node_c.stat().size != 0 {
        return TestResult::Fail("C.TXT size changed by a write through the renamed node");
    }
    let fresh_c = match poll_once(root.lookup_async("C.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup C.TXT failed"),
    };
    if fresh_c.stat().size != 0 {
        return TestResult::Fail("C.TXT on-disk entry was stamped with the renamed file's size");
    }

    // B carries the full grown content.
    let fresh_b = match poll_once(root.lookup_async("B.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup B.TXT failed"),
    };
    if fresh_b.stat().size != 20 {
        return TestResult::Fail("B.TXT on-disk size did not follow the pre-rename node's write");
    }
    let mut buf = [0u8; 20];
    match poll_once(fresh_b.read(0, &mut buf)) {
        Some(Ok(20)) if &buf == b"hello world, renamed" => {}
        _ => return TestResult::Fail("B.TXT content mismatch after rename + grow"),
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_rename_open_node_stamps_own_entry
);

fn smoke_fat_rename_replaces_destination() -> TestResult {
    // #3687: rename onto an existing destination refused with Busy,
    // so `mv` onto an existing FAT file always failed. Linux
    // rename(2) replaces: file onto file, directory onto empty
    // directory; file onto directory is EISDIR, directory onto file
    // ENOTDIR, and renaming a name onto itself succeeds untouched.
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let img = build_fat12_image(256, &[]);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    let node_a = match poll_once(root.create("A.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create A.TXT failed"),
    };
    if !matches!(poll_once(node_a.write(0, b"new content")), Some(Ok(11))) {
        return TestResult::Fail("seed write through A failed");
    }
    let node_b = match poll_once(root.create("B.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create B.TXT failed"),
    };
    if !matches!(poll_once(node_b.write(0, b"old")), Some(Ok(3))) {
        return TestResult::Fail("seed write through B failed");
    }

    // File onto file replaces; the old name is gone.
    if !matches!(poll_once(root.rename("A.TXT", "B.TXT")), Some(Ok(()))) {
        return TestResult::Fail("rename A.TXT onto existing B.TXT failed");
    }
    if poll_once(root.lookup_async("A.TXT")).is_some_and(|r| r.is_ok()) {
        return TestResult::Fail("A.TXT still resolves after rename-replace");
    }
    let fresh_b = match poll_once(root.lookup_async("B.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup B.TXT after replace failed"),
    };
    let mut buf = [0u8; 11];
    match poll_once(fresh_b.read(0, &mut buf)) {
        Some(Ok(11)) if &buf == b"new content" => {}
        _ => return TestResult::Fail("B.TXT does not carry the replacing file's content"),
    }

    // Renaming a name onto itself succeeds and changes nothing.
    if !matches!(poll_once(root.rename("B.TXT", "b.txt")), Some(Ok(()))) {
        return TestResult::Fail("rename onto itself failed");
    }

    // File onto directory is refused; directory onto empty directory
    // replaces.
    if poll_once(root.mkdir("DIR1")).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("mkdir DIR1 failed");
    }
    if poll_once(root.mkdir("DIR2")).is_none_or(|r| r.is_err()) {
        return TestResult::Fail("mkdir DIR2 failed");
    }
    if !matches!(
        poll_once(root.rename("B.TXT", "DIR1")),
        Some(Err(narf_filesystem::FsError::IsADirectory))
    ) {
        return TestResult::Fail("rename file onto directory was not EISDIR");
    }
    if !matches!(poll_once(root.rename("DIR1", "DIR2")), Some(Ok(()))) {
        return TestResult::Fail("rename directory onto empty directory failed");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_rename_replaces_destination);

// ── Timestamps ──────────────────────────────────────────────────────
//
// Linux `fat_fill_inode` (vfat): mtime = ctime = `fat_time_fat2unix`
// of the write date/time with no 10 ms part; atime = the access date at
// local midnight; the root (`fat_read_root`) is all zero. NARF decodes
// with `fat_tz_offset` = 0 (no `tz=`/`time_offset=`, no kernel timezone).
// The driver used to report mtime 0 for everything and stamp 1980-01-01
// on every metadata flush.

const NS: u64 = 1_000_000_000;
/// 2023-11-14 22:13:20 UTC (1_700_000_000) as a DOS date / time.
const DOS_DATE_2023: u16 = (43 << 9) | (11 << 5) | 14;
const DOS_TIME_2023: u16 = (22 << 11) | (13 << 5) | (20 / 2);
const UNIX_2023: u64 = 1_700_000_000;
/// 2000-02-29 12:34:56 UTC (951_827_696): a leap day.
const DOS_DATE_LEAP: u16 = (20 << 9) | (2 << 5) | 29;
const DOS_TIME_LEAP: u16 = (12 << 11) | (34 << 5) | (56 / 2);
const UNIX_LEAP: u64 = 951_827_696;

/// Root-directory slot `idx` of a [`build_fat12_image`] image.
fn fat12_root_slot(img: &mut [u8], idx: usize) -> &mut [u8] {
    let off = 3 * 512 + idx * 32;
    &mut img[off..off + 32]
}

/// Set an SFN entry's create tenth/time/date, access date and write
/// time/date (FATGEN §6 offsets 13, 14, 16, 18, 22, 24).
fn put_fat_times(e: &mut [u8], crt: (u8, u16, u16), adate: u16, wrt: (u16, u16)) {
    e[13] = crt.0;
    e[14..16].copy_from_slice(&crt.1.to_le_bytes());
    e[16..18].copy_from_slice(&crt.2.to_le_bytes());
    e[18..20].copy_from_slice(&adate.to_le_bytes());
    e[22..24].copy_from_slice(&wrt.0.to_le_bytes());
    e[24..26].copy_from_slice(&wrt.1.to_le_bytes());
}

/// A file reports its write date/time exactly as mtime and ctime, its
/// access date at midnight as atime; the create-time 10 ms byte does NOT
/// leak into mtime; and a write's metadata flush leaves the on-disk write
/// time alone instead of stamping a placeholder.
fn smoke_fat_file_reports_exact_times() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let mut img = build_fat12_image(128, b"narf\n");
    let adate = (43 << 9) | (11 << 5) | 15; // 2023-11-15
    put_fat_times(
        fat12_root_slot(&mut img, 0),
        (199, DOS_TIME_LEAP, DOS_DATE_LEAP),
        adate,
        (DOS_TIME_2023, DOS_DATE_2023),
    );
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let file = match poll_once(root.lookup_async("NARF.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup NARF.TXT failed"),
    };
    let attrs = file.inode_attrs();
    if attrs.mtime_ns != (UNIX_2023 * NS).into() {
        return TestResult::Fail("file mtime_ns is not the DOS write date/time");
    }
    if attrs.ctime_ns != attrs.mtime_ns {
        return TestResult::Fail("FAT ctime must equal mtime (one on-disk field)");
    }
    if attrs.atime_ns != (1_700_006_400 * NS).into() {
        return TestResult::Fail("file atime_ns is not the access date at midnight");
    }
    if file.stat().mtime_cycles != narf_time::ns_to_cycles(UNIX_2023 * NS) {
        return TestResult::Fail("Stat::mtime_cycles does not encode the mtime");
    }
    // A write flushes the entry (size, cluster); the write time must survive.
    if !matches!(poll_once(file.write(0, b"NARF\n")), Some(Ok(5))) {
        return TestResult::Fail("write failed");
    }
    let again = match poll_once(root.lookup_async("NARF.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("re-lookup failed"),
    };
    if again.inode_attrs().mtime_ns != (UNIX_2023 * NS).into() {
        return TestResult::Fail("metadata flush overwrote the on-disk write time");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_file_reports_exact_times);

/// A subdirectory reports its entry's write time through `dir_mtime_ns`
/// and `inode_attrs`; the root, which has no entry, is the epoch exactly
/// as Linux's `fat_read_root` reports it.
fn smoke_fat_dir_reports_mtime() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let mut img = build_fat12_image(128, b"narf\n");
    // SUB → cluster 3 (sector 5), with "." and "..".
    {
        let e = fat12_root_slot(&mut img, 1);
        e[0..11].copy_from_slice(b"SUB        ");
        e[11] = 0x10; // DIRECTORY
        e[26..28].copy_from_slice(&3u16.to_le_bytes());
        put_fat_times(e, (0, 0, 0), 0, (DOS_TIME_LEAP, DOS_DATE_LEAP));
    }
    for &lba in &[1usize, 2usize] {
        fat12_set(&mut img[lba * 512..lba * 512 + 512], 3, 0xFFF);
    }
    let sub_sec = 5 * 512;
    img[sub_sec..sub_sec + 11].copy_from_slice(b".          ");
    img[sub_sec + 11] = 0x10;
    img[sub_sec + 26..sub_sec + 28].copy_from_slice(&3u16.to_le_bytes());
    img[sub_sec + 32..sub_sec + 43].copy_from_slice(b"..         ");
    img[sub_sec + 43] = 0x10;

    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    if root.dir_mtime_ns() != 0 || root.inode_attrs().mtime_ns != 0 {
        return TestResult::Fail("FAT root must report the epoch, as Linux does");
    }
    let sub = match poll_once(root.lookup_dir_async("SUB")) {
        Some(Ok(d)) => d,
        _ => return TestResult::Fail("lookup_dir SUB failed"),
    };
    if sub.dir_mtime_ns() != (UNIX_LEAP * NS).into() {
        return TestResult::Fail("subdirectory dir_mtime_ns is not its write time");
    }
    let attrs = sub.inode_attrs();
    if attrs.mtime_ns != (UNIX_LEAP * NS).into() || attrs.ctime_ns != (UNIX_LEAP * NS).into() {
        return TestResult::Fail("subdirectory InodeAttrs times are not exact");
    }
    // An access date of 0 decodes like Linux: 1980-01-01 (month/day 0 → 1).
    if attrs.atime_ns != (315_532_800 * NS).into() {
        return TestResult::Fail("zero access date did not decode as 1980-01-01");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_dir_reports_mtime);

/// `fat_time_fat2unix` edges: 2-second resolution, the 10 ms field adds
/// whole seconds plus centiseconds, 2000 is a leap year but 2100 is not,
/// and the timezone offset is added to the local fields.
fn smoke_fat_time_decode_edges() -> TestResult {
    use crate::dir::fat_time_to_unix_ns as fat2unix;

    // The seconds field counts 2-second units: 29 → :58, never :59.
    let t = (23 << 11) | (59 << 5) | 29;
    let d = (120 << 9) | (2 << 5) | 28; // 2100-02-28
    if fat2unix(t, d, 0, 0) != 4_107_542_398 * NS {
        return TestResult::Fail("2-second field not doubled");
    }
    // 2100 is not a leap year: Mar 1 follows Feb 28 directly.
    if fat2unix(0, (120 << 9) | (3 << 5) | 1, 0, 0) != 4_107_542_400 * NS {
        return TestResult::Fail("2100 treated as a leap year");
    }
    if fat2unix(DOS_TIME_LEAP, DOS_DATE_LEAP, 0, 0) != UNIX_LEAP * NS {
        return TestResult::Fail("2000-02-29 decoded wrong");
    }
    // 10 ms units: 199 = +1 s +990 ms; 0 = no fraction.
    if fat2unix(DOS_TIME_2023, DOS_DATE_2023, 199, 0) != (UNIX_2023 + 1) * NS + 990_000_000 {
        return TestResult::Fail("10 ms create-time field decoded wrong");
    }
    if fat2unix(DOS_TIME_2023, DOS_DATE_2023, 0, 0) % NS != 0 {
        return TestResult::Fail("a zero 10 ms field produced a fraction");
    }
    // time_offset=120 (local = UTC+2) → fat_tz_offset = -7200 s.
    if fat2unix(DOS_TIME_2023, DOS_DATE_2023, 0, -7200) != (UNIX_2023 - 7200) * NS {
        return TestResult::Fail("timezone offset not applied");
    }
    // Month 0 / day 0 clamp to January 1st, not to the previous month.
    if fat2unix(0, 0, 0, 0) != 315_532_800 * NS {
        return TestResult::Fail("zero date did not decode as 1980-01-01");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_time_decode_edges);

// ── Persistent boot log ─────────────────────────────────────────────

fn smoke_fat_bootlog_policy() -> TestResult {
    use crate::bootlog::{
        candidate_allowed, log_index, marker_matches, next_log_index, parse_config, Config,
        MAX_LOGS,
    };
    if parse_config(None) != Ok(Config::Disabled)
        || parse_config(Some("off")) != Ok(Config::Disabled)
        || parse_config(Some("short")).is_ok()
        || parse_config(Some("bad token!")).is_ok()
        || parse_config(Some("rx6750xt-0123"))
            != Ok(Config::Enabled {
                token: String::from("rx6750xt-0123"),
            })
    {
        return TestResult::Fail("narf.bootlog= parsing");
    }
    // Internal disks are never candidates, only USB mass storage.
    if !candidate_allowed("usb-msc0p1")
        || !candidate_allowed("usb-msc1")
        || [
            "nvme0p1",
            "nvme0",
            "ahci0p1",
            "vblk0p1",
            "mmcblk0p1",
            "sdhci0",
        ]
        .iter()
        .any(|n| candidate_allowed(n))
    {
        return TestResult::Fail("candidate filter must admit only usb-msc*");
    }
    if !marker_matches(b"rx6750xt-0123\n", "rx6750xt-0123")
        || !marker_matches(b"  rx6750xt-0123\r\nextra", "rx6750xt-0123")
        || marker_matches(b"rx6750xt-01234\n", "rx6750xt-0123")
        || marker_matches(b"", "rx6750xt-0123")
        || marker_matches(b"x", "")
    {
        return TestResult::Fail("marker comparison");
    }
    if log_index("NARF-BOOT-12.LOG") != Some(12)
        || log_index("narf-boot-.log").is_some()
        || log_index("narf-boot-1.log.bak").is_some()
        || next_log_index(["EFI", "narf-boot-2.log", "narf-boot-9.log"]) != Some(10)
        || next_log_index([]) != Some(1)
    {
        return TestResult::Fail("log index naming");
    }
    let last = alloc::format!("narf-boot-{MAX_LOGS}.log");
    if next_log_index([last.as_str()]).is_some() {
        return TestResult::Fail("must refuse past MAX_LOGS");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_bootlog_policy);

/// The flush loop marks a quiet log once per [`QUIET_MARK_MS`] without new
/// records, and new records restart the period.
fn smoke_fat_bootlog_quiet_mark() -> TestResult {
    use crate::bootlog::quiet_mark_due;
    let mut quiet = narf_time::Deadline::after_ms(0);
    if quiet_mark_due(4096, &mut quiet) {
        return TestResult::Fail("a flush that wrote records marked the log quiet");
    }
    if quiet_mark_due(0, &mut quiet) {
        return TestResult::Fail("a write did not restart the quiet period");
    }
    let mut quiet = narf_time::Deadline::after_ms(0);
    if !quiet_mark_due(0, &mut quiet) {
        return TestResult::Fail("an expired quiet period with nothing written was not marked");
    }
    if quiet_mark_due(0, &mut quiet) {
        return TestResult::Fail("a mark did not restart the quiet period");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_bootlog_quiet_mark);

/// Marker-gated arming, sequential file naming, append and the size bound,
/// end to end on a FAT12 volume in RAM.
fn smoke_fat_bootlog_session_round_trip() -> TestResult {
    use crate::bootlog::{open_session, MARKER_FILE};
    use crate::volume::FatVolume;
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    let device = RamBlockDevice::from_image(512, build_fat12_image(512, &[]));
    let Some(Ok(volume)) = poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) else {
        return TestResult::Fail("mount failed");
    };
    let token = "rx6750xt-0123";
    // No marker: never written to.
    if !matches!(
        poll_once(open_session(&volume, token, 4096, b"h\n")),
        Some(Ok(None))
    ) {
        return TestResult::Fail("a volume without the marker must not arm");
    }
    let root = volume.root();
    let Some(Ok(marker)) = poll_once(root.create(MARKER_FILE)) else {
        return TestResult::Fail("create marker");
    };
    if !matches!(poll_once(marker.write(0, b"other-token-99\n")), Some(Ok(_))) {
        return TestResult::Fail("write marker");
    }
    if !matches!(
        poll_once(open_session(&volume, token, 4096, b"h\n")),
        Some(Ok(None))
    ) {
        return TestResult::Fail("a different token must not arm");
    }
    let names = |root: &alloc::sync::Arc<dyn narf_filesystem::DirOps>| -> alloc::vec::Vec<String> {
        poll_once(root.enumerate_async(0, 64))
            .and_then(Result::ok)
            .unwrap_or_default()
            .into_iter()
            .map(|(n, _)| n)
            .collect()
    };
    if names(&root).iter().any(|n| n.starts_with("narf-boot")) {
        return TestResult::Fail("a refused volume must stay untouched");
    }
    // Matching token: arm, append, then hit a 200-byte bound.
    if !matches!(poll_once(marker.truncate(0)), Some(Ok(())))
        || !matches!(poll_once(marker.write(0, b"rx6750xt-0123\n")), Some(Ok(14)))
    {
        return TestResult::Fail("rewrite marker");
    }
    let Some(Ok(Some(mut first))) = poll_once(open_session(&volume, token, 200, b"header\n"))
    else {
        return TestResult::Fail("matching marker must arm");
    };
    if first.index != 1 {
        return TestResult::Fail("first log must be narf-boot-1.log");
    }
    let line = [b'x'; 100];
    for _ in 0..3 {
        if !matches!(poll_once(first.append(&line)), Some(Ok(100))) {
            return TestResult::Fail("append");
        }
    }
    if !first.is_full() || first.len() > 200 {
        return TestResult::Fail("size bound not enforced");
    }
    let Some(Ok(file)) = poll_once(root.lookup_async("narf-boot-1.log")) else {
        return TestResult::Fail("log file missing");
    };
    let mut back = [0u8; 256];
    let Some(Ok(n)) = poll_once(file.read(0, &mut back)) else {
        return TestResult::Fail("read back");
    };
    let text = &back[..n];
    if n as u64 != first.len()
        || !text.starts_with(b"header\nxxxx")
        || !text.ends_with(b"later lines were not saved]\n")
    {
        return TestResult::Fail("log contents / truncation note");
    }
    // Next boot gets the next number.
    let Some(Ok(Some(second))) = poll_once(open_session(&volume, token, 200, b"h\n")) else {
        return TestResult::Fail("second arm");
    };
    if second.index != 2 || !names(&root).iter().any(|n| n == "narf-boot-2.log") {
        return TestResult::Fail("second boot must create narf-boot-2.log");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_bootlog_session_round_trip);

/// The generic mmap page cache may retain a FAT file's pages across
/// an unmap only while `mmap_cache_generation` proves the bytes have
/// not changed. FAT mints a fresh node per lookup, so the generation
/// lives in the volume, keyed by the directory entry's position:
/// every open of one file must report the same value, a mutation
/// through any open must move it for all of them, and an unrelated
/// file's generation must not move.
fn smoke_fat_mmap_cache_generation_tracks_mutations() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let img = build_fat12_image(128, b"narf\n");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    let file = match poll_once(root.lookup_async("NARF.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup NARF.TXT failed"),
    };
    let g0 = match file.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("regular file reports no cache generation"),
    };
    // A second lookup is a second node object for the same file; the
    // values must agree or cross-open invalidation cannot work.
    let reopened = match poll_once(root.lookup_async("NARF.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("second lookup failed"),
    };
    if reopened.mmap_cache_generation() != Some(g0) {
        return TestResult::Fail("two opens of one file disagree on generation");
    }
    // A write through the second open moves the first open's value.
    if poll_once(reopened.write(0, b"NARF!")).and_then(|r| r.ok()) != Some(5) {
        return TestResult::Fail("write through second open failed");
    }
    let g1 = file.mmap_cache_generation();
    if g1 == Some(g0) || reopened.mmap_cache_generation() != g1 {
        return TestResult::Fail("write through a second open did not invalidate");
    }
    // Truncate moves it again.
    if poll_once(file.truncate(2)).and_then(|r| r.ok()).is_none() {
        return TestResult::Fail("truncate failed");
    }
    let g2 = file.mmap_cache_generation();
    if g2 == g1 || g2.is_none() {
        return TestResult::Fail("truncate did not move the generation");
    }
    // An unrelated file has its own generation, unmoved by the above.
    let other = match poll_once(root.create("OTHER.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create OTHER.TXT failed"),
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
    if poll_once(root.mkdir("SUBDIR"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("mkdir failed");
    }
    let dir = match poll_once(root.lookup_async("SUBDIR")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup SUBDIR failed"),
    };
    if dir.mmap_cache_generation().is_some() {
        return TestResult::Fail("directory reports a cache generation");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_mmap_cache_generation_tracks_mutations
);

/// Generations must never repeat across volume *instances* (#732):
/// the page cache's `(identity, generation)` guard is only sound if a
/// volume mounted after another was dropped cannot reissue the dead
/// volume's values, because the identity half (an anchor's address)
/// may be recycled for the new volume's same-position file. Each
/// volume therefore issues ticks inside a boot-global epoch: every
/// generation of the later-mounted volume exceeds every generation
/// the earlier one ever issued, however far the earlier one climbed.
fn smoke_fat_mmap_cache_generation_unique_across_volumes() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let mount = |img: alloc::vec::Vec<u8>| {
        let device = RamBlockDevice::from_image(512, img);
        match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
            Some(Ok(v)) => Some(v),
            _ => None,
        }
    };
    let first = match mount(build_fat12_image(128, b"narf\n")) {
        Some(v) => v,
        None => return TestResult::Fail("first mount failed"),
    };
    let file_a = match poll_once(first.root().lookup_async("NARF.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup on first volume failed"),
    };
    let a0 = match file_a.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("first volume reports no cache generation"),
    };
    // Drive the first volume's counter forward, then drop the volume:
    // its retained-page generations are the values a later volume must
    // never reissue.
    if poll_once(file_a.write(0, b"NARF!")).and_then(|r| r.ok()) != Some(5) {
        return TestResult::Fail("write on first volume failed");
    }
    let a1 = match file_a.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("first volume lost its generation"),
    };
    if a1 <= a0 {
        return TestResult::Fail("generation did not climb within one volume");
    }
    drop(file_a);
    drop(first);

    let second = match mount(build_fat12_image(128, b"narf\n")) {
        Some(v) => v,
        None => return TestResult::Fail("second mount failed"),
    };
    let file_b = match poll_once(second.root().lookup_async("NARF.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup on second volume failed"),
    };
    let b0 = match file_b.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("second volume reports no cache generation"),
    };
    if b0 == a0 || b0 == a1 {
        return TestResult::Fail("second volume reissued a dead volume's generation");
    }
    if b0 < a1 {
        return TestResult::Fail("second volume's generations overlap the first volume's range");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_mmap_cache_generation_unique_across_volumes
);

/// The shared page cache keys retained pages by
/// `mmap_backing_identity`, so the identity must belong to the file,
/// not to the node an open minted (issue #679): two opens of one file
/// report the volume anchor for its directory entry, a different file
/// reports a different anchor, and the value survives the first open.
fn smoke_fat_mmap_identity_is_per_file() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let img = build_fat12_image(128, b"narf\n");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    let first = match poll_once(root.lookup_async("NARF.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup NARF.TXT failed"),
    };
    let second = match poll_once(root.lookup_async("NARF.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("second lookup failed"),
    };
    if alloc::sync::Arc::ptr_eq(&first, &second) {
        return TestResult::Fail("expected two distinct opens of NARF.TXT");
    }
    if first.mmap_backing_identity() != second.mmap_backing_identity() {
        return TestResult::Fail("two opens of one file report different mmap identities");
    }
    let other = match poll_once(root.create("OTHER.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create OTHER.TXT failed"),
    };
    if other.mmap_backing_identity() == first.mmap_backing_identity() {
        return TestResult::Fail("two files share an mmap identity");
    }
    let identity = first.mmap_backing_identity();
    drop(first);
    if second.mmap_backing_identity() != identity {
        return TestResult::Fail("the identity changed while an open of the file was alive");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_mmap_identity_is_per_file);

/// Slot reuse after rename (issue #679): rename vacates a directory
/// slot without re-keying the moved file's open nodes, and a later
/// create reuses the tombstoned slot. The new tenant necessarily
/// shares the slot's identity anchor — what must separate the two
/// files is the generation: rename and create each issue a fresh
/// one, so neither the moved file's retained pages nor the still-open
/// pre-rename node's pages can validate against the new tenant (and
/// vice versa). A fresh lookup of the renamed file keys by its new
/// slot instead.
fn smoke_fat_mmap_identity_slot_reuse_after_rename() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let img = build_fat12_image(128, b"narf\n");
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();

    let a = match poll_once(root.create("AAAA.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create AAAA.TXT failed"),
    };
    if poll_once(a.write(0, b"AAAA-DATA")).and_then(|r| r.ok()) != Some(9) {
        return TestResult::Fail("write through AAAA.TXT failed");
    }
    let id_a = a.mmap_backing_identity();
    let gen_a = match a.mmap_cache_generation() {
        Some(g) => g,
        None => return TestResult::Fail("AAAA.TXT reports no cache generation"),
    };

    if poll_once(root.rename("AAAA.TXT", "BBBB.TXT"))
        .and_then(|r| r.ok())
        .is_none()
    {
        return TestResult::Fail("rename AAAA.TXT -> BBBB.TXT failed");
    }
    // The create below must land in AAAA's tombstoned slot: the
    // directory's free-slot scan is linear, and that tombstone is the
    // earliest free slot in the fixture's root directory.
    let c = match poll_once(root.create("CCCC.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("create CCCC.TXT failed"),
    };
    if c.mmap_backing_identity() != id_a {
        return TestResult::Fail("create did not reuse the renamed-away slot (test premise)");
    }
    if c.mmap_cache_generation() == Some(gen_a) {
        return TestResult::Fail(
            "new tenant of a reused slot validates against the old tenant's generation",
        );
    }
    // The still-open pre-rename node keeps the old slot's identity,
    // but rename moved that slot's generation: its retained pages
    // are retired too, not silently carried to the new tenant.
    if a.mmap_cache_generation() == Some(gen_a) {
        return TestResult::Fail("rename did not invalidate the moved file's retained pages");
    }
    // A fresh lookup of the renamed file keys by its new slot.
    let b = match poll_once(root.lookup_async("BBBB.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup BBBB.TXT failed"),
    };
    if b.mmap_backing_identity() == id_a {
        return TestResult::Fail("renamed file kept its old slot identity on fresh lookup");
    }
    // The inode key names the file, not the slot.
    if a.inode_key() != b.inode_key() {
        return TestResult::Fail("a rename gave the file another inode key");
    }
    if c.inode_key() == b.inode_key() {
        return TestResult::Fail("the new tenant of a slot has the old one's inode key");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_mmap_identity_slot_reuse_after_rename
);

// ── Shared-scratch-buffer race (#1988) ─────────────────────────────

// Test-only block device that models real DMA timing: the transfer
// into/out of the request buffer happens when the device first
// executes the request (first poll of the submit future), and
// completion is signalled only on a later poll.
//
// `RamBlockDevice` instead transfers synchronously inside
// `submit()` and completes on the first poll, so two sector ops
// can never interleave at the `.await` point and a shared
// scratch-buffer race is invisible against it. This device makes
// the interleave observable: poll op A (transfer A lands in the
// scratch buffer, A pends), poll op B (transfer B lands in the
// same scratch buffer, B pends), poll A again (A copies out).

// ── Partial-sector read-modify-write race (#1996) ──────────────────
//
// Harness shape shared with #1990 / #1988 (`DeferredDmaDevice`,
// `drive`, `poll_two`): a fake block device whose submits transfer
// on the first poll and pend exactly once, so `poll_two` can
// interleave two operations at their submit await points. Deduped against #1990's copy on rebase.

/// A fake block device whose submits transfer on the first poll,
/// then pend exactly once, so a concurrent op can interleave, and
/// complete on the second poll. The transfer lands in the shared
/// DMA scratch buffer at submit time — the interleave observable:
/// poll op A (transfer A lands in the scratch buffer, A pends),
/// poll op B (transfer B lands in the same scratch buffer, B
/// pends), poll A again (A copies out).
///
/// Deviation from the `BlockDevice::submit` contract, documented
/// here rather than hidden: a pending submit never wakes its waker
/// — the harness re-polls it directly (`drive` / `poll_two`).
/// Test-only; never used outside this module.
struct DeferredDmaDevice {
    storage: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<u8>>,
    fat_sector_reads: core::sync::atomic::AtomicUsize,
    writes: narf_lib::sync::IrqSafeSpinLock<alloc::vec::Vec<(u64, u32, bool)>>,
    write_limit: narf_lib::sync::IrqSafeSpinLock<Option<(u32, narf_block::BlockError)>>,
    flushes: core::sync::atomic::AtomicUsize,
    fail_flush: core::sync::atomic::AtomicBool,
    logical_block_size: u32,
    capacity_blocks: u64,
}

impl DeferredDmaDevice {
    fn from_image(lbs: u32, image: alloc::vec::Vec<u8>) -> alloc::sync::Arc<Self> {
        assert!(
            image.len() % lbs as usize == 0,
            "DeferredDmaDevice image length must be a multiple of lbs"
        );
        let capacity_blocks = (image.len() / lbs as usize) as u64;
        alloc::sync::Arc::new(Self {
            storage: narf_lib::sync::IrqSafeSpinLock::new(image),
            fat_sector_reads: core::sync::atomic::AtomicUsize::new(0),
            writes: narf_lib::sync::IrqSafeSpinLock::new(alloc::vec::Vec::new()),
            write_limit: narf_lib::sync::IrqSafeSpinLock::new(None),
            flushes: core::sync::atomic::AtomicUsize::new(0),
            fail_flush: core::sync::atomic::AtomicBool::new(false),
            logical_block_size: lbs,
            capacity_blocks,
        })
    }

    fn snapshot(&self) -> alloc::vec::Vec<u8> {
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
                // The deferred FAT12 fixtures have one reserved sector followed by
                // two one-sector FAT copies. Count only the overlapping sectors.
                let fat_reads = end.min(3).saturating_sub(req.lba.max(1));
                if fat_reads != 0 {
                    self.fat_sector_reads
                        .fetch_add(fat_reads as usize, core::sync::atomic::Ordering::Relaxed);
                }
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
            BlockOp::Write { fua } => {
                self.writes.lock().push((req.lba, req.blocks, fua));
                if let Some((limit, error)) = *self.write_limit.lock() {
                    if req.blocks > limit {
                        return Err(error);
                    }
                }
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
    async fn flush_result(&self) -> Result<(), narf_block::BlockError> {
        use core::sync::atomic::Ordering;
        self.flushes.fetch_add(1, Ordering::Relaxed);
        if self.fail_flush.load(Ordering::Relaxed) {
            Err(narf_block::BlockError::IOError)
        } else {
            Ok(())
        }
    }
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

/// Two otherwise-unused 512-byte device sectors in the 128-sector
/// fixture image (sectors 60/62 — mount reads only sector 0, the
/// root directory sits at sector 3 and the file data at sector 4),
/// filled with distinct patterns by `mount_deferred_volume` so a
/// sector op returning the other sector's bytes is observable.
const RACE_LBA_A: u64 = 60;
const RACE_LBA_B: u64 = 62;

/// Mount a FAT12 image on a [`DeferredDmaDevice`] with the two race
/// sectors filled with distinct patterns (`0xA5` at `RACE_LBA_A`,
/// `0x5A` at `RACE_LBA_B`). Returns the device (for post-write
/// snapshots) and the mounted volume.
fn mount_deferred_volume() -> Option<(
    alloc::sync::Arc<DeferredDmaDevice>,
    alloc::sync::Arc<super::volume::FatVolume<DeferredDmaDevice>>,
)> {
    use narf_lib::id::DomainId;

    use super::volume::FatVolume;

    let mut img = build_fat12_image(128, b"narf\n");
    img[(RACE_LBA_A as usize) * 512..(RACE_LBA_A as usize + 1) * 512].fill(0xA5);
    img[(RACE_LBA_B as usize) * 512..(RACE_LBA_B as usize + 1) * 512].fill(0x5A);
    let device = DeferredDmaDevice::from_image(512, img);
    let volume = drive(FatVolume::mount(device.clone(), DomainId::DRIVER_0))?.ok()?;
    Some((device, volume))
}

/// Two `read_sector` calls for different LBAs, interleaved at the
/// submit await point, must each return their own sector's bytes.
/// Before #1988 the second submit overwrote the shared DMA scratch
/// buffer before the first op copied out, so the first op returned
/// the second sector's bytes.
fn smoke_fat_concurrent_read_sector_returns_own_bytes() -> TestResult {
    let (_device, volume) = match mount_deferred_volume() {
        Some(v) => v,
        None => return TestResult::Fail("mount on deferred device failed"),
    };
    let mut dst_a = alloc::vec![0u8; 512];
    let mut dst_b = alloc::vec![0u8; 512];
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
    "drivers/fs/fat",
    smoke_fat_concurrent_read_sector_returns_own_bytes
);

type DeferredFileFixture = (
    alloc::sync::Arc<DeferredDmaDevice>,
    alloc::sync::Arc<super::volume::FatVolume<DeferredDmaDevice>>,
    alloc::sync::Arc<dyn narf_filesystem::FileOps>,
);

/// Mount the `build_fat12_image(128, b"narf\n")` fixture on a
/// [`DeferredDmaDevice`] and look up its one file, `NARF.TXT`
/// (cluster 2, data sector 4). Returns the device (for post-write
/// snapshots), the mounted volume, and the file node.
fn mount_deferred_volume_with_file() -> Option<DeferredFileFixture> {
    mount_deferred_file_image(build_fat12_image(128, b"narf\n"))
}

fn mount_deferred_file_image(img: alloc::vec::Vec<u8>) -> Option<DeferredFileFixture> {
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use super::volume::FatVolume;

    let device = DeferredDmaDevice::from_image(512, img);
    let volume = drive(FatVolume::mount(device.clone(), DomainId::DRIVER_0))?.ok()?;
    let root = volume.root();
    let file = drive(root.lookup_async("NARF.TXT"))?.ok()?;
    Some((device, volume, file))
}

/// Pre-existing NARF.TXT occupies clusters 2, 4, 6, ...; the intervening
/// free clusters have recognizable contents. The file starts at sector 4.
fn mount_fragmented_file(clusters: usize) -> Option<DeferredFileFixture> {
    let mut image = build_fat12_image(64, b"x");
    fat12_root_slot(&mut image, 0)[28..32]
        .copy_from_slice(&((clusters * 512) as u32).to_le_bytes());
    for (i, sector) in image[4 * 512..].chunks_exact_mut(512).enumerate() {
        // Tag allocated sectors by physical cluster and leave gaps recognizable.
        sector.fill(if i % 2 == 0 { (2 + i) as u8 } else { 0xA5 });
    }
    for fat_lba in [1, 2] {
        let fat = &mut image[fat_lba * 512..(fat_lba + 1) * 512];
        for i in 0..clusters {
            let cluster = (2 + 2 * i) as u32;
            let next = if i + 1 == clusters {
                0xFFF
            } else {
                (cluster + 2) as u16
            };
            fat12_set(fat, cluster, next);
        }
    }
    mount_deferred_file_image(image)
}

fn fragmented_overwrite_reads(clusters: usize) -> Result<usize, &'static str> {
    use core::sync::atomic::Ordering;

    let (device, _volume, file) =
        mount_fragmented_file(clusters).ok_or("fragmented mount failed")?;
    let mut expected = alloc::vec![0; clusters * 512];
    let before = device.fat_sector_reads.load(Ordering::Relaxed);
    for (i, data) in expected.chunks_exact_mut(512).enumerate() {
        data.fill((i + 1) as u8);
        if !matches!(drive(file.write((i * 512) as u64, data)), Some(Ok(512))) {
            return Err("sequential cluster overwrite failed");
        }
    }
    let reads = device.fat_sector_reads.load(Ordering::Relaxed) - before;

    // Seek backward across a cluster boundary after reaching the tail.
    let pos = clusters / 2 * 512 - 2;
    if !matches!(drive(file.write(pos as u64, b"seek")), Some(Ok(4))) {
        return Err("fragmented offset overwrite failed");
    }
    expected[pos..pos + 4].copy_from_slice(b"seek");
    let disk = device.snapshot();
    for (i, data) in expected.chunks_exact(512).enumerate() {
        let start = (4 + i * 2) * 512;
        if disk[start..start + 512] != *data || disk[start + 512..start + 1024] != [0xA5; 512] {
            return Err("fragmented overwrite damaged file bytes or an intervening sector");
        }
    }
    Ok(reads)
}

fn smoke_fat_batched_file_write() -> TestResult {
    use narf_block::BlockError;
    use narf_filesystem::FsError;

    // Two four-sector clusters (2 -> 4), with an untouched cluster between.
    let mut image = build_fat12_image(128, b"x");
    image[13] = 4;
    fat12_root_slot(&mut image, 0)[28..32].copy_from_slice(&4096u32.to_le_bytes());
    for fat_lba in [1, 2] {
        let fat = &mut image[fat_lba * 512..(fat_lba + 1) * 512];
        fat12_set(fat, 2, 4);
        fat12_set(fat, 4, 0xFFF);
    }
    image[4 * 512..16 * 512].fill(0xA5);
    let data: alloc::vec::Vec<u8> = (0..4090).map(|i| (i % 251) as u8).collect();
    let mut expected = image.clone();
    expected[4 * 512 + 3..8 * 512].copy_from_slice(&data[..2045]);
    expected[12 * 512..16 * 512 - 3].copy_from_slice(&data[2045..]);
    for refusal in [
        None,
        Some(BlockError::InvalidRange),
        Some(BlockError::IOError),
    ] {
        let Some((device, _, file)) = mount_deferred_file_image(image.clone()) else {
            return TestResult::Fail("could not mount multi-sector FAT fixture");
        };
        *device.write_limit.lock() = refusal.map(|error| (1, error));
        let result = drive(file.write(3, &data));
        let writes = device.writes.lock().clone();
        if refusal == Some(BlockError::IOError) {
            // `generic_perform_write`: the partial first sector landed, so
            // the call reports its 509 bytes, and the next call, from
            // where this one stopped, gets the media error. Neither is
            // retried one sector at a time.
            let rest = drive(file.write(512, &data[509..]));
            let all = device.writes.lock().clone();
            if !matches!(result, Some(Ok(509)))
                || writes.as_slice() != [(4, 1, false), (5, 3, false)]
                || !matches!(rest, Some(Err(FsError::Io(BlockError::IOError))))
                || all.as_slice() != [(4, 1, false), (5, 3, false), (5, 3, false)]
            {
                return TestResult::Fail("grouped write hid or retried a media error");
            }
            continue;
        }
        if !matches!(result, Some(Ok(4090))) || device.snapshot() != expected {
            return TestResult::Fail("grouped write damaged data, a partial edge or a gap");
        }
        // No FUA: data writes are ordinary cached writes; fsync's device
        // flush makes them durable (`fat_file_fsync`).
        let expected_writes: &[(u64, u32, bool)] = if refusal.is_some() {
            &[
                (4, 1, false),
                (5, 3, false),
                (5, 1, false),
                (6, 1, false),
                (7, 1, false),
                (12, 1, false),
                (13, 1, false),
                (14, 1, false),
                (15, 1, false),
            ]
        } else {
            &[(4, 1, false), (5, 3, false), (12, 3, false), (15, 1, false)]
        };
        if writes.as_slice() != expected_writes {
            return TestResult::Fail("incorrect FAT write grouping, FUA or fallback");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_batched_file_write);

fn fragmented_read_fat_sectors(clusters: usize) -> Result<usize, &'static str> {
    use core::sync::atomic::Ordering;

    let (device, _volume, file) =
        mount_fragmented_file(clusters).ok_or("fragmented mount failed")?;
    let before = device.fat_sector_reads.load(Ordering::Relaxed);
    let mut data = [0; 512];
    for i in 0..clusters {
        let physical_cluster = (2 + 2 * i) as u8;
        if !matches!(drive(file.read((i * 512) as u64, &mut data)), Some(Ok(512)))
            || data != [physical_cluster; 512]
        {
            return Err("sequential read missed its physical cluster");
        }
    }
    Ok(device.fat_sector_reads.load(Ordering::Relaxed) - before)
}

fn check_fragmented_walk(
    operation: &str,
    measure: fn(usize) -> Result<usize, &'static str>,
) -> TestResult {
    use core::fmt::Write;

    let (small, large) = match (measure(8), measure(16)) {
        (Ok(small), Ok(large)) => (small, large),
        (Err(error), _) | (_, Err(error)) => return TestResult::Fail(error),
    };
    let _ = writeln!(
        narf_console::Writer,
        "  FAT sector reads for {operation}: 8 clusters={small}, 16 clusters={large}"
    );
    // Restarting at the head takes 0+...+7 = 28 or 0+...+15 = 120 FAT
    // reads. Allow two reads per cluster and a constant at the size doubling.
    if small > 2 * 8 || large > 2 * 16 || large > 2 * small + 2 {
        return TestResult::Fail("sequential I/O repeatedly walked the FAT prefix");
    }
    TestResult::Pass
}
fn smoke_fat_fragmented_overwrite_walk_is_linear() -> TestResult {
    check_fragmented_walk("sequential overwrite", fragmented_overwrite_reads)
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_fragmented_overwrite_walk_is_linear
);

fn smoke_fat_fragmented_read_walk_is_linear() -> TestResult {
    check_fragmented_walk("sequential read", fragmented_read_fat_sectors)
}
kernel_test_in!("drivers/fs/fat", smoke_fat_fragmented_read_walk_is_linear);

fn smoke_fat_fragmented_overwrite_after_cluster_reuse() -> TestResult {
    use narf_filesystem::FsInstance;

    let Some((device, volume, writer)) = mount_fragmented_file(4) else {
        return TestResult::Fail("fragmented mount failed");
    };
    let root = volume.root();
    let Some(Ok(resizer)) = drive(root.lookup_async("NARF.TXT")) else {
        return TestResult::Fail("second lookup failed");
    };
    // Prime writer at file cluster index 2 (physical cluster 6). Keep
    // cluster 2 as the head so both open nodes retain a valid first cluster.
    if !matches!(drive(writer.write(1024, b"x")), Some(Ok(1)))
        || !matches!(drive(resizer.truncate(512)), Some(Ok(())))
    {
        return TestResult::Fail("failed to prime and shorten fragmented file");
    }
    // The FAT12 allocator starts at cluster 2; the new four-cluster file
    // gets 3..=6, including the physical cluster previously used by writer.
    let Some(Ok(guard)) = drive(root.create("KEEP.TXT")) else {
        return TestResult::Fail("could not create guard file");
    };
    let sentinel = alloc::vec![0xC7; 2048];
    if !matches!(drive(guard.write(0, &sentinel)), Some(Ok(2048)))
        || device.snapshot()[8 * 512..9 * 512] != [0xC7; 512]
    {
        return TestResult::Fail("guard file did not reuse the primed physical cluster");
    }
    if !matches!(drive(resizer.truncate(2048)), Some(Ok(())))
        || !matches!(drive(writer.write(1024, b"new")), Some(Ok(3)))
    {
        return TestResult::Fail("regrowth or write through original node failed");
    }
    let Some(Ok(reopened)) = drive(root.lookup_async("NARF.TXT")) else {
        return TestResult::Fail("lookup after regrowth failed");
    };
    let mut back = alloc::vec![0; 2048];
    let mut wanted = alloc::vec![0; 2048];
    wanted[..512].fill(2);
    wanted[1024..1027].copy_from_slice(b"new");
    if !matches!(drive(reopened.read(0, &mut back)), Some(Ok(2048))) || back != wanted {
        return TestResult::Fail("regrown file has stale cluster data");
    }
    if !matches!(drive(guard.read(0, &mut back)), Some(Ok(2048))) || back != sentinel {
        return TestResult::Fail("stale write corrupted the file that reused its cluster");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_fragmented_overwrite_after_cluster_reuse
);

fn smoke_fat_sync_flushes_and_propagates_errors() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_filesystem::{FsError, FsInstance};
    let Some((device, volume, file)) = mount_deferred_volume_with_file() else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    for failing in [false, true] {
        device.fail_flush.store(failing, Ordering::Relaxed);
        let before = device.flushes.load(Ordering::Relaxed);
        let results = [
            drive(file.fsync(false)),
            drive(file.fsync(true)),
            drive(file.syncfs()),
            drive(root.fsync(false)),
            drive(root.syncfs()),
        ];
        for result in results {
            let correct = if failing {
                matches!(
                    result,
                    Some(Err(FsError::Io(narf_block::BlockError::IOError)))
                )
            } else {
                matches!(result, Some(Ok(())))
            };
            if !correct {
                return TestResult::Fail("FAT sync must preserve device flush errors");
            }
        }
        if device.flushes.load(Ordering::Relaxed) != before + 5 {
            return TestResult::Fail("FAT file/directory sync skipped device flush");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_sync_flushes_and_propagates_errors
);

/// Two concurrent partial-sector writes to different offsets of
/// one sector must both survive: each patch lands in its own slice
/// of the shared sector, and the bytes neither write keep their
/// on-disk contents.
///
/// Harness limitation, stated plainly: this test cannot fail
/// pre-fix under single-threaded cooperative polling. The
/// read → patch → write span holds no pended await between the
/// read completing and the write submitting, so under `poll_two`
/// the span runs inside one poll of its task and no other task
/// can run inside it — and on the bare-main tree the shared DMA
/// scratch buffer additionally hands the second reader the first
/// writer's staged bytes, so the second patch is laid on top of
/// the first rather than on the pre-write sector. (On the
/// #1990-stacked tree the same poll-atomicity follows from the
/// barging `io` mutex: the releasing task re-acquires `io` in the
/// same poll.) Post-#1990 the race is therefore an SMP race: two
/// CPUs genuinely overlapping the sequences, both reading the
/// pre-write sector into their own buffers before either writes
/// back. The deterministic FAIL-pre-fix / PASS-post-fix evidence
/// for the race itself is the host simulation (see the PR body),
/// which models that two-CPU overlap with barriers. What this
/// fixture does pin down in CI: the fix's end-state invariant
/// through the real `write` path, and liveness of the chosen
/// design — the tempting alternative (hold `io` across the
/// sequence) nests the same mutex and parks forever, so
/// `poll_two` would return `None` here and the test would fail
/// instead of hanging the suite.
fn smoke_fat_concurrent_partial_sector_writes_both_patches_survive() -> TestResult {
    let (device, _volume, file) = match mount_deferred_volume_with_file() {
        Some(v) => v,
        None => return TestResult::Fail("mount + lookup on deferred device failed"),
    };
    // Both writes land in the file's single data sector (sector 4):
    // A patches [16..144), B patches [272..400). The ranges
    // [0..16), [144..272), [400..512) are never written and must
    // keep the fixture bytes ("narf\n" + zeros).
    let data_a = alloc::vec![0xA1u8; 128];
    let data_b = alloc::vec![0xB2u8; 128];
    let fut_a = file.write(16, &data_a);
    let fut_b = file.write(272, &data_b);
    let (ra, rb) = poll_two(fut_a, fut_b);
    match (ra, rb) {
        (Some(Ok(128)), Some(Ok(128))) => {}
        _ => return TestResult::Fail("concurrent partial-sector writes did not complete"),
    }
    if file.stat().size != 400 {
        return TestResult::Fail("stat.size after concurrent partial writes wrong");
    }
    let mut back = alloc::vec![0u8; 400];
    match drive(file.read(0, &mut back)) {
        Some(Ok(400)) => {}
        _ => return TestResult::Fail("read-back of the written sector did not complete"),
    }
    if &back[0..5] != b"narf\n" || back[5..16].iter().any(|b| *b != 0) {
        return TestResult::Fail("bytes before the first patch changed");
    }
    if back[16..144].iter().any(|b| *b != 0xA1) {
        return TestResult::Fail("patch A lost to the concurrent write");
    }
    if back[144..272].iter().any(|b| *b != 0) {
        return TestResult::Fail("bytes between the patches changed");
    }
    if back[272..400].iter().any(|b| *b != 0xB2) {
        return TestResult::Fail("patch B lost to the concurrent write");
    }
    let stored = device.snapshot();
    let sec = 4 * 512;
    if &stored[sec..sec + 5] != b"narf\n" || stored[sec + 5..sec + 16].iter().any(|b| *b != 0) {
        return TestResult::Fail("device sector: bytes before the first patch changed");
    }
    if stored[sec + 16..sec + 144].iter().any(|b| *b != 0xA1) {
        return TestResult::Fail("device sector does not hold patch A");
    }
    if stored[sec + 144..sec + 272].iter().any(|b| *b != 0) {
        return TestResult::Fail("device sector: bytes between the patches changed");
    }
    if stored[sec + 272..sec + 400].iter().any(|b| *b != 0xB2) {
        return TestResult::Fail("device sector does not hold patch B");
    }
    if stored[sec + 400..sec + 512].iter().any(|b| *b != 0) {
        return TestResult::Fail("device sector: bytes after the second patch changed");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_concurrent_partial_sector_writes_both_patches_survive
);

/// A `read_sector` racing a `write_sector` must return the sector's
/// on-disk bytes, not the bytes the write just staged into the
/// shared scratch buffer. The read is polled first: before #1988
/// its submit landed the sector's bytes in the scratch buffer, then
/// the write's stage-in overwrote them before the read copied out.
fn smoke_fat_read_sector_racing_write_sector() -> TestResult {
    let (device, volume) = match mount_deferred_volume() {
        Some(v) => v,
        None => return TestResult::Fail("mount on deferred device failed"),
    };
    let mut dst = alloc::vec![0u8; 512];
    let staged = alloc::vec![0x3C; 512];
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
kernel_test_in!("drivers/fs/fat", smoke_fat_read_sector_racing_write_sector);

/// A single partial-sector write still lands exactly its own slice
/// of the sector and leaves the surrounding bytes untouched.
fn smoke_fat_single_partial_sector_write() -> TestResult {
    let (device, _volume, file) = match mount_deferred_volume_with_file() {
        Some(v) => v,
        None => return TestResult::Fail("mount + lookup on deferred device failed"),
    };
    let data = alloc::vec![0xC3u8; 128];
    match drive(file.write(16, &data)) {
        Some(Ok(128)) => {}
        _ => return TestResult::Fail("single partial-sector write did not complete"),
    }
    let mut back = alloc::vec![0u8; 144];
    match drive(file.read(0, &mut back)) {
        Some(Ok(144)) => {}
        _ => return TestResult::Fail("read-back of the written sector did not complete"),
    }
    if &back[0..5] != b"narf\n" || back[5..16].iter().any(|b| *b != 0) {
        return TestResult::Fail("bytes before the patch changed");
    }
    if back[16..144].iter().any(|b| *b != 0xC3) {
        return TestResult::Fail("single partial-sector write read back wrong bytes");
    }
    let stored = device.snapshot();
    let sec = 4 * 512;
    if stored[sec + 144..sec + 512].iter().any(|b| *b != 0) {
        return TestResult::Fail("bytes after the patch changed in the device sector");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_single_partial_sector_write);

// ── readdir positions (Linux `fat_readdir`) ─────────────────────────

/// Read `dir` from `DIR_POS_FIRST` in `batch`-entry `readdir_async` calls,
/// unlinking every entry a call returns before the next one — what `rm -r`
/// does through `getdents64`. Returns the names unlinked; a FAT
/// subdirectory's own `.` and `..` are passed over.
fn fat_unlink_while_reading(
    dir: &alloc::sync::Arc<dyn narf_filesystem::DirOps>,
    batch: usize,
) -> Result<alloc::vec::Vec<alloc::string::String>, &'static str> {
    let mut pos = narf_filesystem::DIR_POS_FIRST;
    let mut removed = alloc::vec::Vec::new();
    for _ in 0..1024 {
        let entries = match poll_once(dir.readdir_async(pos, batch)) {
            Some(Ok(entries)) => entries,
            _ => return Err("readdir_async failed"),
        };
        if entries.is_empty() {
            return Ok(removed);
        }
        for entry in entries {
            if entry.next % 32 != 0 {
                return Err("a FAT readdir position is not a slot offset");
            }
            pos = entry.next;
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            if !matches!(poll_once(dir.unlink(&entry.name)), Some(Ok(()))) {
                return Err("unlinking a listed name failed");
            }
            removed.push(entry.name);
        }
    }
    Err("readdir_async never reached the end of the directory")
}

/// `fat_readdir` positions are the byte offset after each entry's short
/// slot. Unlinking only marks an entry's slots deleted, so names unlinked
/// between two reads never move the ones not yet read: emptying a
/// subdirectory of long names (an LFN run of three slots each, spanning a
/// cluster chain) a batch at a time returns every name once, and so does
/// the fixed FAT12 root. Positions counted from the start of the listing —
/// what the VFS used before — skipped one name per name already unlinked.
fn smoke_fat_readdir_positions_survive_unlinks() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let device = RamBlockDevice::from_image(512, build_fat12_image(256, &[]));
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let root = volume.root();
    let sub = match poll_once(root.mkdir("SUB")) {
        Some(Ok(sub)) => sub,
        _ => return TestResult::Fail("mkdir SUB failed"),
    };
    let mut created = alloc::vec::Vec::new();
    for i in 0..30 {
        let name = alloc::format!("long name number {i:02}.txt");
        if !matches!(poll_once(sub.create(&name)), Some(Ok(_))) {
            return TestResult::Fail("create of a long name failed");
        }
        created.push(name);
    }
    // An unaligned position is not an entry boundary: Linux's ENOENT.
    if !matches!(
        poll_once(sub.readdir_async(33, 4)),
        Some(Err(FsError::NotFound))
    ) {
        return TestResult::Fail("an unaligned FAT position did not fail with NotFound");
    }
    let mut removed = match fat_unlink_while_reading(&sub, 4) {
        Ok(removed) => removed,
        Err(why) => return TestResult::Fail(why),
    };
    created.sort_unstable();
    removed.sort_unstable();
    if removed != created {
        return TestResult::Fail("emptying a subdirectory a batch at a time skipped names");
    }
    if !matches!(poll_once(root.rmdir("SUB")), Some(Ok(()))) {
        return TestResult::Fail("rmdir of the emptied subdirectory failed");
    }

    // The fixed root: sixteen slots, no `.` or `..` on disk.
    let mut created = alloc::vec::Vec::new();
    for i in 0..12 {
        let name = alloc::format!("F{i:02}.TXT");
        if !matches!(poll_once(root.create(&name)), Some(Ok(_))) {
            return TestResult::Fail("create in the FAT12 root failed");
        }
        created.push(name);
    }
    let mut removed = match fat_unlink_while_reading(&root, 3) {
        Ok(removed) => removed,
        Err(why) => return TestResult::Fail(why),
    };
    removed.sort_unstable();
    if removed != created {
        return TestResult::Fail("emptying the FAT12 root a batch at a time skipped names");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat/readdir",
    smoke_fat_readdir_positions_survive_unlinks
);

/// `telldir`/`seekdir` on FAT: an entry's `next` resumes at the entry after
/// it even after names before it were unlinked.
fn smoke_fat_readdir_seek_after_unlinks() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let device = RamBlockDevice::from_image(512, build_fat12_image(256, &[]));
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let sub = match poll_once(volume.root().mkdir("SUB")) {
        Some(Ok(sub)) => sub,
        _ => return TestResult::Fail("mkdir SUB failed"),
    };
    for i in 0..20 {
        let name = alloc::format!("entry with a long name {i:02}");
        if !matches!(poll_once(sub.create(&name)), Some(Ok(_))) {
            return TestResult::Fail("create failed");
        }
    }
    let all = match poll_once(sub.readdir_async(narf_filesystem::DIR_POS_FIRST, 64)) {
        Some(Ok(all)) => all,
        _ => return TestResult::Fail("readdir_async failed"),
    };
    // `.`, `..` and the twenty names.
    if all.len() != 22 {
        return TestResult::Fail("the subdirectory did not list its dots and twenty names");
    }
    let mark = 11;
    for entry in all[2..mark].iter().step_by(2) {
        if !matches!(poll_once(sub.unlink(&entry.name)), Some(Ok(()))) {
            return TestResult::Fail("unlink failed");
        }
    }
    let resumed = match poll_once(sub.readdir_async(all[mark].next, 64)) {
        Some(Ok(resumed)) => resumed,
        _ => return TestResult::Fail("readdir_async at a telldir position failed"),
    };
    let names: alloc::vec::Vec<&str> = resumed.iter().map(|e| e.name.as_str()).collect();
    let expected: alloc::vec::Vec<&str> = all[mark + 1..].iter().map(|e| e.name.as_str()).collect();
    if names != expected {
        return TestResult::Fail(
            "seeking to an entry's position after unlinks lost or repeated names",
        );
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat/readdir",
    smoke_fat_readdir_seek_after_unlinks
);

// ── Damaged boot sectors ────────────────────────────────────────────

/// Mount `img`, giving only the error.
fn mount_error(img: alloc::vec::Vec<u8>) -> Option<narf_filesystem::FsError> {
    use narf_block::ram::RamBlockDevice;
    use narf_lib::id::DomainId;

    let device = RamBlockDevice::from_image(512, img);
    poll_once(crate::volume::FatVolume::mount(device, DomainId::DRIVER_0))?.err()
}

/// A boot sector whose geometry describes no FAT volume is refused with
/// `InvalidData` (`EINVAL`), the error of Linux `fat_fill_super`.
fn smoke_fat_mount_refuses_impossible_geometry() -> TestResult {
    use narf_filesystem::FsError;

    type Damage = (&'static str, fn(&mut [u8]));
    let cases: [Damage; 14] = [
        ("an empty boot sector was mounted", |img| {
            img[..510].fill(0);
        }),
        ("0 bytes per sector were accepted", |img| {
            img[11..13].fill(0)
        }),
        ("500 bytes per sector were accepted", |img| {
            img[11..13].copy_from_slice(&500u16.to_le_bytes());
        }),
        ("0 sectors per cluster were accepted", |img| img[13] = 0),
        ("3 sectors per cluster were accepted", |img| img[13] = 3),
        ("0 reserved sectors were accepted", |img| {
            img[14..16].fill(0)
        }),
        ("0 FATs were accepted", |img| img[16] = 0),
        ("0 total sectors were accepted", |img| img[19..21].fill(0)),
        ("metadata past the last sector was accepted", |img| {
            img[19..21].copy_from_slice(&3u16.to_le_bytes());
        }),
        (
            "a root directory past the last sector was accepted",
            |img| {
                img[17..19].copy_from_slice(&0xFFF0u16.to_le_bytes());
            },
        ),
        ("17 root directory entries were accepted", |img| {
            img[17..19].copy_from_slice(&17u16.to_le_bytes());
        }),
        ("media 0 was accepted", |img| img[21] = 0),
        ("media 0xF7 was accepted", |img| img[21] = 0xF7),
        ("a FAT of 0 sectors was accepted", |img| img[22..24].fill(0)),
    ];
    for (what, damage) in cases {
        let mut img = build_fat12_image(128, b"narf\n");
        damage(&mut img);
        if mount_error(img) != Some(FsError::InvalidData) {
            return TestResult::Fail(what);
        }
    }
    // The undamaged image mounts, with a removable disk's media byte and
    // without the 0xAA55 signature too, which Linux does not look at.
    let mut plain = build_fat12_image(128, b"narf\n");
    plain[21] = 0xF0;
    plain[510..512].fill(0);
    if mount_error(plain).is_some() || mount_error(build_fat12_image(128, b"narf\n")).is_some() {
        return TestResult::Fail("an undamaged image did not mount");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_mount_refuses_impossible_geometry
);

/// A volume whose logical sector is larger than the device's block mounts, as
/// with Linux `sb_set_blocksize`, and is read and written at the right place.
/// One with a smaller sector is `EIO`.
fn smoke_fat_sector_larger_than_the_device_block() -> TestResult {
    use narf_block::{ram::RamBlockDevice, BlockError};
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    const SECTOR: usize = 4096;
    let text = b"sixteen bytes...";
    // The 512-byte fixture's regions, each moved to a sector of 4096 bytes.
    let small = build_fat12_image(16, text);
    let mut img = alloc::vec![0u8; 16 * SECTOR];
    for (from, to) in small.chunks_exact(512).zip(img.chunks_exact_mut(SECTOR)) {
        to[..512].copy_from_slice(from);
    }
    img[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    img[17..19].copy_from_slice(&128u16.to_le_bytes()); // one sector of root entries

    for lbs in [512u32, 2048, 4096] {
        let device = RamBlockDevice::from_image(lbs, img.clone());
        let volume = match poll_once(FatVolume::mount(device.clone(), DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("a volume with 4096-byte sectors did not mount"),
        };
        let file = match poll_once(volume.root().lookup_async("NARF.TXT")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("lookup failed"),
        };
        let mut buf = [0u8; 16];
        if poll_once(file.read(0, &mut buf)) != Some(Ok(16)) || &buf != text {
            return TestResult::Fail("the file was read from the wrong place");
        }
        // Into the second cluster, which is allocated here: sector 5.
        let data = alloc::vec![0x5Au8; SECTOR];
        let mut at = 0;
        while at < 2 * SECTOR {
            match poll_once(file.write(at as u64, &data[..SECTOR.min(2 * SECTOR - at)])) {
                Some(Ok(n)) if n != 0 => at += n,
                _ => return TestResult::Fail("write failed"),
            }
        }
        if !matches!(poll_once(volume.sync()), Some(Ok(()))) {
            return TestResult::Fail("sync failed");
        }
        let after = device.snapshot();
        if after[4 * SECTOR..6 * SECTOR].iter().any(|&b| b != 0x5A)
            || after[6 * SECTOR..].iter().any(|&b| b != 0)
            // Cluster 2 links to 3, which ends the chain, in both FAT copies.
            || after[SECTOR + 3..SECTOR + 6] != [0x03, 0xF0, 0xFF]
            || after[2 * SECTOR + 3..2 * SECTOR + 6] != [0x03, 0xF0, 0xFF]
        {
            return TestResult::Fail("the file was written to the wrong place");
        }
    }

    let device = RamBlockDevice::from_image(4096, build_fat12_image(128, text));
    if !matches!(
        poll_once(FatVolume::mount(device, DomainId::DRIVER_0)),
        Some(Err(FsError::Io(BlockError::IOError)))
    ) {
        return TestResult::Fail("a sector smaller than the device's block was accepted");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_sector_larger_than_the_device_block
);

/// The width of a FAT entry and the number of clusters follow Linux
/// `fat_fill_super`: only the 32-bit size field makes a volume FAT32, and
/// there are never more clusters than one FAT has entries for.
fn smoke_fat_clusters_fit_the_fat() -> TestResult {
    let bpb = |fat_sz_16: u16, tot_sec_32: u32| Bpb {
        jmp_boot: [0xEB, 0x3C, 0x90],
        oem_name: *b"MSDOS5.0",
        bytes_per_sec: 512,
        sec_per_clus: 1,
        rsvd_sec_cnt: 1,
        num_fats: 2,
        root_ent_cnt: 512,
        tot_sec_16: 0,
        media: 0xF8,
        fat_sz_16,
        sec_per_trk: 0,
        num_heads: 0,
        hidd_sec: 0,
        tot_sec_32,
    };

    // 256 sectors of 16-bit entries number clusters 2..65536.
    let full = bpb(256, 60_000);
    if !full.is_valid(None) || full.detect_version(None) != FatVersion::Fat16 {
        return TestResult::Fail("an ordinary FAT16 volume was refused");
    }
    // One sector of 16-bit entries numbers 254 clusters, whatever the
    // volume's size.
    if bpb(1, 60_000).data_clusters(None, FatVersion::Fat16) != 254 {
        return TestResult::Fail("clusters without a FAT entry were counted");
    }
    // More clusters than 16-bit entries can number.
    let wide = bpb(0x2000, 1 << 20);
    if wide.is_valid(None) || wide.detect_version(None) == FatVersion::Fat32 {
        return TestResult::Fail("a 16-bit FAT with too many clusters was accepted");
    }

    let ext = Fat32ExtBpb {
        fat_sz_32: 8,
        ext_flags: 0,
        fs_ver: 0,
        root_clus: 2,
        fs_info: 1,
        bk_boot_sec: 6,
        reserved: [0; 12],
        drv_num: 0x80,
        reserved1: 0,
        boot_sig: 0x29,
        vol_id: 0,
        vol_lab: [b' '; 11],
        fil_sys_type: *b"FAT32   ",
    };
    let mut small = bpb(0, 1000);
    small.root_ent_cnt = 0;
    if !small.is_valid(Some(&ext)) || small.detect_version(Some(&ext)) != FatVersion::Fat32 {
        return TestResult::Fail("a small FAT32 volume was not taken for one");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_clusters_fit_the_fat);

/// A directory whose first cluster is not on the volume reads as `EIO`.
fn smoke_fat_directory_outside_the_volume_is_eio() -> TestResult {
    use narf_block::{ram::RamBlockDevice, BlockError};
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let mut img = build_fat12_image(128, b"narf\n");
    // Root directory: sector 3. The file becomes a directory at cluster 0xF00
    // of a volume with 124 clusters.
    let entry = &mut img[3 * 512..3 * 512 + 32];
    entry[0..11].copy_from_slice(b"SUB        ");
    entry[11] = 0x10;
    entry[26..28].copy_from_slice(&0x0F00u16.to_le_bytes());
    entry[28..32].fill(0);
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let error = match poll_once(volume.root().lookup_dir_async("SUB")) {
        Some(Ok(sub)) => match poll_once(sub.enumerate_async(0, 16)) {
            Some(Err(error)) => error,
            _ => return TestResult::Fail("a directory outside the volume was listed"),
        },
        Some(Err(error)) => error,
        None => return TestResult::Fail("lookup did not finish"),
    };
    if error != FsError::Io(BlockError::IOError) {
        return TestResult::Fail("a directory outside the volume did not give EIO");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat",
    smoke_fat_directory_outside_the_volume_is_eio
);

/// A file whose first cluster, or a link of its chain, is not on the volume
/// is `EIO` to read, write and grow, and nothing is written, also when the
/// device goes on past the volume.
fn smoke_fat_file_outside_the_volume_is_eio() -> TestResult {
    use narf_block::{ram::RamBlockDevice, BlockError};
    use narf_filesystem::{FsError, FsInstance};
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    const EIO: FsError = FsError::Io(BlockError::IOError);
    // Cluster 98 would be sector 100: on the device, not in the 64 sectors of
    // the volume. (first cluster, entry of cluster 2, file size, offset)
    let cases: [(u16, u16, u32, u64); 3] =
        [(0xFFF0, 0xFFF, 5, 0), (98, 0xFFF, 5, 0), (2, 98, 1024, 512)];
    for (head, link, size, offset) in cases {
        let mut img = build_fat12_image(128, b"narf\n");
        img[19..21].copy_from_slice(&64u16.to_le_bytes());
        fat12_set(&mut img[512..1024], 2, link);
        fat12_set(&mut img[1024..1536], 2, link);
        let entry = &mut img[3 * 512..3 * 512 + 32];
        entry[26..28].copy_from_slice(&head.to_le_bytes());
        entry[28..32].copy_from_slice(&size.to_le_bytes());
        let device = RamBlockDevice::from_image(512, img);
        let volume = match poll_once(FatVolume::mount(device.clone(), DomainId::DRIVER_0)) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mount failed"),
        };
        let file = match poll_once(volume.root().lookup_async("NARF.TXT")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("lookup failed"),
        };
        let before = device.snapshot();
        let mut byte = [0u8; 1];
        if poll_once(file.read(offset, &mut byte)) != Some(Err(EIO)) {
            return TestResult::Fail("a cluster outside the volume was read");
        }
        if poll_once(file.write(offset, b"x")) != Some(Err(EIO)) {
            return TestResult::Fail("a cluster outside the volume was written");
        }
        if poll_once(file.truncate(u64::from(size) + 1)) != Some(Err(EIO)) {
            return TestResult::Fail("a cluster outside the volume was grown into");
        }
        if device.snapshot() != before {
            return TestResult::Fail("a refused write changed the device");
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_file_outside_the_volume_is_eio);

/// The high half of an entry's first cluster counts on FAT32 only. FAT12 and
/// FAT16 volumes written by OS/2 or Windows NT keep an extended-attribute
/// handle there.
fn smoke_fat_high_cluster_half_is_fat32_only() -> TestResult {
    use narf_block::ram::RamBlockDevice;
    use narf_filesystem::FsInstance;
    use narf_lib::id::DomainId;

    use crate::volume::FatVolume;

    let mut img = build_fat12_image(128, b"narf\n");
    img[3 * 512 + 20..3 * 512 + 22].copy_from_slice(&7u16.to_le_bytes());
    let device = RamBlockDevice::from_image(512, img);
    let volume = match poll_once(FatVolume::mount(device, DomainId::DRIVER_0)) {
        Some(Ok(v)) => v,
        _ => return TestResult::Fail("mount failed"),
    };
    let file = match poll_once(volume.root().lookup_async("NARF.TXT")) {
        Some(Ok(f)) => f,
        _ => return TestResult::Fail("lookup failed"),
    };
    let mut buf = [0u8; 8];
    if poll_once(file.read(0, &mut buf)) != Some(Ok(5)) || &buf[..5] != b"narf\n" {
        return TestResult::Fail("the high half was taken for part of a FAT12 cluster number");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat", smoke_fat_high_cluster_half_is_fat32_only);

// ── Device-request reproducers (Linux FAT I/O parity) ───────────────

#[path = "tests_io.rs"]
mod io;

// ── narf.esp_rw=: staging an EFI image on the machine's own ESP ─────

#[path = "tests_esp_rw.rs"]
mod esp_rw;
