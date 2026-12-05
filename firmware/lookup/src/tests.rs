//! Host tests: `cargo test -p narf-firmware-lookup` (also run by
//! `cargo narf test host-test`).
//!
//! The `.zst` fixtures are synthetic: `fixtures/gen.py` documents how they
//! were made, and `fixture::synthetic` regenerates their exact content.

extern crate std;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::admission::{self, Kind, UnsignedRefused, NRFW_MAGIC};
use crate::fixture::{rle_frame, skippable_frame, stored_frame, synthetic};
use crate::search::{self, Encoding, FileError, Miss, Source, PATH_MAX, SEARCH_DIRS};
use crate::zstd::{decompress, parse_header, ZstdError};
use crate::{xxh64, MAX_FIRMWARE_BYTES};

const SINGLE: &[u8] = include_bytes!("fixtures/single.zst");
const WINDOWED: &[u8] = include_bytes!("fixtures/windowed.zst");
const NOSIZE: &[u8] = include_bytes!("fixtures/nosize.zst");

// ── xxh64 ────────────────────────────────────────────────────────────

#[test]
fn xxh64_matches_reference_vectors() {
    // xxHash's own test vectors (seed 0).
    assert_eq!(xxh64(b"", 0), 0xEF46_DB37_51D8_E999);
    assert_eq!(xxh64(b"a", 0), 0xD24E_C4F1_A98C_6E5B);
    assert_eq!(xxh64(b"abc", 0), 0x44BC_2CF5_AD77_0999);
    // `zstd -lv` prints the low 32 bits it stored for each fixture.
    assert_eq!(xxh64(&synthetic(160_000, 1), 0) as u32, 0xed54_1e2d);
    assert_eq!(xxh64(&synthetic(24_000, 2), 0) as u32, 0xc795_d9e5);
    assert_eq!(xxh64(&synthetic(2_000, 3), 0) as u32, 0x94d4_e506);
}

// ── zstd: good files ─────────────────────────────────────────────────

#[test]
fn zstd_cli_single_segment_frame_decodes_exactly() {
    let header = parse_header(SINGLE).unwrap();
    assert_eq!(header.content_size, 160_000);
    assert_eq!(
        header.window_size, 160_000,
        "single segment: window = content"
    );
    assert!(header.has_checksum);
    assert_eq!(
        decompress(SINGLE, MAX_FIRMWARE_BYTES).unwrap(),
        synthetic(160_000, 1)
    );
}

#[test]
fn zstd_cli_windowed_multi_block_frame_decodes_exactly() {
    let header = parse_header(WINDOWED).unwrap();
    assert_eq!(header.content_size, 24_000);
    assert_eq!(header.window_size, 1024, "Window_Descriptor parsed");
    assert_eq!(
        decompress(WINDOWED, MAX_FIRMWARE_BYTES).unwrap(),
        synthetic(24_000, 2)
    );
}

#[test]
fn zstd_stored_frames_round_trip_at_every_size_class() {
    // 0, 1-byte FCS, 2-byte FCS (+256 bias), 4-byte FCS with several blocks.
    for len in [0usize, 1, 255, 256, 257, 65_791, 65_792, 300_000] {
        let payload = synthetic(len, len as u32);
        let frame = stored_frame(&payload);
        assert_eq!(parse_header(&frame).unwrap().content_size, len as u64);
        assert_eq!(
            decompress(&frame, MAX_FIRMWARE_BYTES).unwrap(),
            payload,
            "len {len}"
        );
    }
}

#[test]
fn zstd_rle_frame_with_honest_size_decodes() {
    assert_eq!(
        decompress(&rle_frame(100, 0xAB, 100), 1 << 20).unwrap(),
        vec![0xAB; 100]
    );
}

// ── zstd: refused headers ────────────────────────────────────────────

#[test]
fn zstd_requires_declared_content_size_like_linux() {
    assert_eq!(parse_header(NOSIZE), Err(ZstdError::UnknownContentSize));
    assert_eq!(
        decompress(NOSIZE, MAX_FIRMWARE_BYTES),
        Err(ZstdError::UnknownContentSize)
    );
}

#[test]
fn zstd_refuses_bad_magic_reserved_bit_and_dictionaries() {
    let good = stored_frame(b"hello firmware");
    assert_eq!(decompress(b"", 1 << 20), Err(ZstdError::Truncated));
    assert_eq!(
        decompress(b"NRFW-not-zstd", 1 << 20),
        Err(ZstdError::BadMagic)
    );
    // A leading skippable frame is not the firmware frame.
    let mut skippable_first = skippable_frame(4);
    skippable_first.extend_from_slice(&good);
    assert_eq!(
        decompress(&skippable_first, 1 << 20),
        Err(ZstdError::BadMagic)
    );

    let mut reserved = good.clone();
    reserved[4] |= 0x08;
    assert_eq!(decompress(&reserved, 1 << 20), Err(ZstdError::ReservedBit));

    // Frame header with a 1-byte Dictionary_ID field: id 7 needs a
    // dictionary, id 0 means none.
    let with_dict = |id: u8| {
        let payload = b"dict";
        let mut frame = Vec::new();
        frame.extend_from_slice(&crate::zstd::MAGIC.to_le_bytes());
        frame.push(0x20 | 0x01); // single segment, 1-byte FCS, 1-byte dict id
        frame.push(id);
        frame.push(payload.len() as u8);
        frame.extend_from_slice(&[(1 | ((payload.len() as u32) << 3)) as u8, 0, 0]);
        frame.extend_from_slice(payload);
        frame
    };
    assert_eq!(
        decompress(&with_dict(7), 1 << 20),
        Err(ZstdError::DictionaryRequired)
    );
    assert_eq!(decompress(&with_dict(0), 1 << 20).unwrap(), b"dict");
}

// ── zstd: oversized output ───────────────────────────────────────────

#[test]
fn zstd_refuses_declared_content_over_the_limit_before_allocating() {
    // Declared sizes the kernel must never try to allocate.
    for declared in [MAX_FIRMWARE_BYTES as u64 + 1, u64::from(u32::MAX), u64::MAX] {
        let frame = rle_frame(declared, 0, 16);
        assert_eq!(
            decompress(&frame, MAX_FIRMWARE_BYTES),
            Err(ZstdError::TooLarge)
        );
    }
    // And a real file over the caller's limit.
    assert_eq!(decompress(SINGLE, 159_999), Err(ZstdError::TooLarge));
    assert!(
        decompress(SINGLE, 160_000).is_ok(),
        "exactly at the limit is fine"
    );
}

#[test]
fn zstd_refuses_window_over_the_limit() {
    // Not single segment: Window_Descriptor exponent 20 → 1 GiB window,
    // with a 2-byte FCS of 300 bytes.
    let mut frame = Vec::new();
    frame.extend_from_slice(&crate::zstd::MAGIC.to_le_bytes());
    frame.push(0x40);
    frame.push(20 << 3);
    frame.extend_from_slice(&((300 - 256) as u16).to_le_bytes());
    frame.extend_from_slice(&[(1 | (2 << 1) | (300 << 3)) as u8, (300u32 >> 5) as u8, 0]);
    frame.push(0x11);
    assert_eq!(parse_header(&frame).unwrap().window_size, 1 << 30);
    assert_eq!(
        decompress(&frame, MAX_FIRMWARE_BYTES),
        Err(ZstdError::TooLarge)
    );
}

#[test]
fn zstd_block_bomb_is_refused_not_materialised() {
    // 13 bytes that ask for one RLE block of 2 MiB - 1. Block_Maximum_Size
    // is 128 KiB, so the decoder must refuse the block before filling it.
    let bomb = rle_frame((2 << 20) - 1, 0, (2 << 20) - 1);
    assert!(bomb.len() < 16);
    assert_eq!(
        decompress(&bomb, MAX_FIRMWARE_BYTES),
        Err(ZstdError::Corrupt)
    );
    // Same over the block limit by one byte.
    let just_over = rle_frame(128 * 1024 + 1, 0, 128 * 1024 + 1);
    assert_eq!(
        decompress(&just_over, MAX_FIRMWARE_BYTES),
        Err(ZstdError::Corrupt)
    );
}

#[test]
fn zstd_refuses_frames_that_lie_about_their_size() {
    // Regenerates more than it declared.
    assert!(decompress(&rle_frame(10, 1, 100), 1 << 20).is_err());
    // Regenerates less than it declared.
    assert_eq!(
        decompress(&rle_frame(100, 1, 10), 1 << 20),
        Err(ZstdError::LengthMismatch)
    );
}

// ── zstd: truncated and corrupted files ──────────────────────────────

fn prefixes(len: usize) -> impl Iterator<Item = usize> {
    (0..len.min(64))
        .chain((64..len).step_by(97))
        .chain(len.saturating_sub(8)..len)
}

#[test]
fn zstd_truncated_files_are_refused() {
    for (name, file) in [("single", SINGLE), ("windowed", WINDOWED)] {
        for cut in prefixes(file.len()) {
            assert!(
                decompress(&file[..cut], MAX_FIRMWARE_BYTES).is_err(),
                "{name}: {cut}-byte prefix accepted"
            );
        }
    }
    let stored = stored_frame(&synthetic(5000, 9));
    for cut in 0..stored.len() {
        assert!(
            decompress(&stored[..cut], MAX_FIRMWARE_BYTES).is_err(),
            "stored prefix {cut}"
        );
    }
}

#[test]
fn zstd_truncated_checksum_is_refused() {
    let frame = stored_frame(b"checksummed");
    for cut in 1..=4 {
        assert!(decompress(&frame[..frame.len() - cut], 1 << 20).is_err());
    }
}

#[test]
fn zstd_corrupted_bytes_never_decode_to_different_content() {
    // Every byte of the windowed fixture and of a stored frame, and a stride
    // through the large one: flipping it must give an error or, where the bit
    // is not significant, the original content. Never a panic, never other
    // bytes.
    let cases: [(&[u8], Vec<u8>, usize); 3] = [
        (WINDOWED, synthetic(24_000, 2), 1),
        (SINGLE, synthetic(160_000, 1), 53),
        (&stored_frame(&synthetic(3000, 4)), synthetic(3000, 4), 1),
    ];
    for (file, want, stride) in cases {
        for at in (0..file.len()).step_by(stride) {
            for mask in [0x01u8, 0x80, 0xFF] {
                let mut bad = file.to_vec();
                bad[at] ^= mask;
                if let Ok(got) = decompress(&bad, MAX_FIRMWARE_BYTES) {
                    assert_eq!(got, want, "flip {mask:#x} at {at} decoded to other bytes");
                }
            }
        }
    }
}

#[test]
fn zstd_checksum_mismatch_is_reported() {
    let mut frame = stored_frame(b"payload bytes");
    let last = frame.len() - 1;
    frame[last] ^= 0x40;
    assert_eq!(
        decompress(&frame, 1 << 20),
        Err(ZstdError::ChecksumMismatch)
    );
    // A flipped payload byte (inside a Raw block) is caught the same way.
    let mut frame = stored_frame(b"payload bytes");
    let at = frame.len() - 6;
    frame[at] ^= 0x01;
    assert_eq!(
        decompress(&frame, 1 << 20),
        Err(ZstdError::ChecksumMismatch)
    );
}

#[test]
fn zstd_only_skippable_frames_may_follow() {
    let payload = synthetic(700, 5);
    let frame = stored_frame(&payload);
    let mut ok = frame.clone();
    ok.extend_from_slice(&skippable_frame(0));
    ok.extend_from_slice(&skippable_frame(33));
    assert_eq!(decompress(&ok, 1 << 20).unwrap(), payload);

    let mut garbage = frame.clone();
    garbage.push(0);
    assert_eq!(decompress(&garbage, 1 << 20), Err(ZstdError::TrailingData));

    let mut second = frame.clone();
    second.extend_from_slice(&stored_frame(b"more"));
    assert_eq!(decompress(&second, 1 << 20), Err(ZstdError::TrailingData));

    let mut short_skip = frame.clone();
    let skip = skippable_frame(33);
    short_skip.extend_from_slice(&skip[..skip.len() - 1]);
    assert_eq!(
        decompress(&short_skip, 1 << 20),
        Err(ZstdError::TrailingData)
    );
}

#[test]
fn zstd_garbage_inputs_never_panic() {
    let mut state = 0x1234_5678u32;
    for len in 0..512usize {
        let mut junk = Vec::with_capacity(len + 5);
        junk.extend_from_slice(&crate::zstd::MAGIC.to_le_bytes());
        for _ in 0..len {
            state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            junk.push((state >> 16) as u8);
        }
        let _ = decompress(&junk, 1 << 20);
    }
}

// ── lookup order ─────────────────────────────────────────────────────

/// A root filesystem in a map. Paths in `dirs` are directories; `fail`
/// injects read errors. Every read and existence probe is recorded.
#[derive(Default)]
struct MapSource {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
    fail: BTreeMap<String, FileError>,
    reads: Vec<String>,
    probes: Vec<String>,
}

impl MapSource {
    fn with(mut self, path: &str, bytes: &[u8]) -> Self {
        self.files.insert(path.to_string(), bytes.to_vec());
        self
    }
    fn failing(mut self, path: &str, error: FileError) -> Self {
        self.fail.insert(path.to_string(), error);
        self
    }
    fn dir(mut self, path: &str) -> Self {
        self.dirs.insert(path.to_string());
        self
    }
}

impl Source for MapSource {
    fn read(&mut self, path: &str, limit: usize) -> Result<Vec<u8>, FileError> {
        self.reads.push(path.to_string());
        if let Some(error) = self.fail.get(path) {
            return Err(*error);
        }
        if self.dirs.contains(path) {
            return Err(FileError::NotRegular);
        }
        match self.files.get(path) {
            Some(bytes) if bytes.len() > limit => Err(FileError::TooLarge),
            Some(bytes) => Ok(bytes.clone()),
            None => Err(FileError::NotFound),
        }
    }
    fn exists(&mut self, path: &str) -> bool {
        self.probes.push(path.to_string());
        self.files.contains_key(path) || self.dirs.contains(path)
    }
}

/// The fake verifier: packed blobs are "signed" when their payload starts
/// with `SIGNED`; raw blobs follow the unsigned policy.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Refusal {
    Unsigned,
    BadSignature,
}

fn packed(payload: &[u8]) -> Vec<u8> {
    let mut out = payload.to_vec();
    out.extend_from_slice(&NRFW_MAGIC);
    out
}

fn verifier(allow_unsigned: bool) -> impl FnMut(Vec<u8>) -> Result<(Kind, Vec<u8>), Refusal> {
    move |bytes| match admission::admit(&bytes, allow_unsigned) {
        Err(UnsignedRefused) => Err(Refusal::Unsigned),
        Ok(Kind::Packed) if bytes.starts_with(b"SIGNED") => Ok((Kind::Packed, bytes)),
        Ok(Kind::Packed) => Err(Refusal::BadSignature),
        Ok(Kind::Raw) => Ok((Kind::Raw, bytes)),
    }
}

const NAME: &str = "amdgpu/psp_13_0_4_toc.bin";
const BASE: &str = "lib/firmware/amdgpu/psp_13_0_4_toc.bin";
const UPDATES: &str = "lib/firmware/updates/amdgpu/psp_13_0_4_toc.bin";

fn zst(path: &str) -> String {
    alloc::format!("{path}.zst")
}

#[test]
fn candidates_follow_linux_suffix_major_order() {
    let got: Vec<(Encoding, String)> = search::candidates(NAME)
        .map(|(encoding, _, path)| (encoding, path))
        .collect();
    let want = vec![
        (Encoding::Plain, UPDATES.to_string()),
        (Encoding::Plain, BASE.to_string()),
        (Encoding::Zstd, zst(UPDATES)),
        (Encoding::Zstd, zst(BASE)),
        (Encoding::Xz, alloc::format!("{UPDATES}.xz")),
        (Encoding::Xz, alloc::format!("{BASE}.xz")),
    ];
    assert_eq!(got, want);
    assert_eq!(SEARCH_DIRS, ["lib/firmware/updates", "lib/firmware"]);
}

#[test]
fn plain_name_wins_over_name_zst() {
    let mut fs = MapSource::default()
        .with(BASE, b"plain")
        .with(&zst(BASE), &stored_frame(b"compressed"));
    let found = search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap();
    assert_eq!(
        (found.dir, found.encoding),
        ("lib/firmware", Encoding::Plain)
    );
    assert_eq!(found.value.1, b"plain");
    assert_eq!(fs.reads, vec![UPDATES.to_string(), BASE.to_string()]);
}

#[test]
fn plain_in_base_wins_over_zst_in_updates() {
    // Suffix passes are outermost, as in `_request_firmware`.
    let mut fs = MapSource::default()
        .with(BASE, b"plain")
        .with(&zst(UPDATES), &stored_frame(b"newer, compressed"));
    let found = search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap();
    assert_eq!(found.encoding, Encoding::Plain);
    assert_eq!(found.value.1, b"plain");
}

#[test]
fn name_zst_is_used_when_name_is_absent() {
    let payload = synthetic(4096, 77);
    let mut fs = MapSource::default().with(&zst(BASE), &stored_frame(&payload));
    let found = search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap();
    assert_eq!(
        (found.dir, found.encoding),
        ("lib/firmware", Encoding::Zstd)
    );
    assert_eq!(found.value, (Kind::Raw, payload));
    assert_eq!(
        fs.reads,
        vec![
            UPDATES.to_string(),
            BASE.to_string(),
            zst(UPDATES),
            zst(BASE)
        ]
    );
    assert!(
        fs.probes.is_empty(),
        "the .xz pass must not run after a load"
    );
}

#[test]
fn updates_directory_wins_within_a_pass() {
    let mut fs = MapSource::default()
        .with(&zst(UPDATES), &stored_frame(b"update"))
        .with(&zst(BASE), &stored_frame(b"base"));
    let found = search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap();
    assert_eq!(
        (found.dir, found.value.1.as_slice()),
        ("lib/firmware/updates", &b"update"[..])
    );
}

#[test]
fn corrupt_candidate_does_not_hide_a_later_good_one() {
    let mut corrupt = stored_frame(b"update");
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    let mut fs = MapSource::default()
        .with(&zst(UPDATES), &corrupt)
        .with(&zst(BASE), &stored_frame(b"base"));
    let found = search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap();
    assert_eq!(found.value.1, b"base");
}

#[test]
fn corrupt_last_candidate_ends_the_request() {
    // rc of the pass is the last candidate's, and it is not ENOENT, so the
    // .xz pass does not run.
    let mut fs = MapSource::default()
        .with(&zst(BASE), b"\x28\xb5\x2f\xfd garbage")
        .with(&alloc::format!("{BASE}.xz"), b"xz");
    let miss = search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap_err();
    assert!(matches!(miss, Miss::Zstd(_)), "{miss:?}");
    assert!(fs.probes.is_empty());
}

#[test]
fn unreadable_plain_candidate_stops_the_suffix_chain() {
    // Linux: `-EIO` from the last "" candidate is not `-ENOENT`.
    let mut fs = MapSource::default()
        .failing(BASE, FileError::Io)
        .with(&zst(BASE), &stored_frame(b"never read"));
    let miss = search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap_err();
    assert_eq!(miss, Miss::File(FileError::Io));
    assert!(!fs.reads.contains(&zst(BASE)));

    // An error on a candidate that is not the last is overwritten by the
    // last one's ENOENT, so the .zst pass runs.
    let mut fs = MapSource::default()
        .failing(UPDATES, FileError::Io)
        .with(&zst(BASE), &stored_frame(b"read"));
    let found = search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap();
    assert_eq!(found.value.1, b"read");
}

#[test]
fn directory_and_oversized_candidates_are_misses() {
    let mut fs = MapSource::default().dir(BASE);
    assert_eq!(
        search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap_err(),
        Miss::File(FileError::NotRegular)
    );
    let mut fs = MapSource::default().with(BASE, &[0u8; 64]);
    assert_eq!(
        search::search(&mut fs, NAME, 63, verifier(true)).unwrap_err(),
        Miss::File(FileError::TooLarge)
    );
    // The decompressed size is bounded by the same limit: a 9-byte file
    // that declares 64 bytes.
    let mut fs = MapSource::default().with(&zst(BASE), &rle_frame(64, 0, 64));
    assert_eq!(
        search::search(&mut fs, NAME, 63, verifier(true)).unwrap_err(),
        Miss::Zstd(ZstdError::TooLarge)
    );
}

#[test]
fn missing_everywhere_is_not_found_and_xz_only_is_reported() {
    let mut fs = MapSource::default();
    let miss = search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap_err();
    assert!(miss.is_not_found());
    assert_eq!(fs.reads.len(), 4);
    assert_eq!(fs.probes.len(), 2);

    let mut fs = MapSource::default().with(&alloc::format!("{BASE}.xz"), b"xz");
    assert_eq!(
        search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap_err(),
        Miss::XzUnsupported
    );
}

#[test]
fn over_long_names_end_the_request() {
    let name = "a".repeat(PATH_MAX);
    let mut fs = MapSource::default();
    assert_eq!(
        search::search(&mut fs, &name, 1 << 20, verifier(true)).unwrap_err(),
        Miss::File(FileError::NameTooLong)
    );
    assert!(fs.reads.is_empty());
}

// ── signed vs raw, allow-unsigned on/off ─────────────────────────────

#[test]
fn raw_distro_blob_needs_allow_unsigned() {
    let raw = synthetic(2048, 11);
    let mut fs = MapSource::default().with(&zst(BASE), &stored_frame(&raw));
    assert_eq!(
        search::search(&mut fs, NAME, 1 << 20, verifier(false)).unwrap_err(),
        Miss::Refused(Refusal::Unsigned)
    );
    let mut fs = MapSource::default().with(&zst(BASE), &stored_frame(&raw));
    let found = search::search(&mut fs, NAME, 1 << 20, verifier(true)).unwrap();
    assert_eq!(found.value, (Kind::Raw, raw));
}

#[test]
fn packed_blob_is_verified_under_either_policy() {
    for allow_unsigned in [false, true] {
        let mut fs = MapSource::default().with(&zst(BASE), &stored_frame(&packed(b"SIGNED fw")));
        let found = search::search(&mut fs, NAME, 1 << 20, verifier(allow_unsigned)).unwrap();
        assert_eq!(found.value.0, Kind::Packed);

        let mut fs = MapSource::default().with(BASE, &packed(b"forged fw"));
        assert_eq!(
            search::search(&mut fs, NAME, 1 << 20, verifier(allow_unsigned)).unwrap_err(),
            Miss::Refused(Refusal::BadSignature)
        );
    }
}

#[test]
fn refused_candidate_does_not_hide_a_later_signed_one() {
    // A raw file in updates/ refused under the signed policy; the packed
    // blob in /lib/firmware still loads.
    let mut fs = MapSource::default()
        .with(&zst(UPDATES), &stored_frame(b"raw vendor bytes"))
        .with(&zst(BASE), &stored_frame(&packed(b"SIGNED fw")));
    let found = search::search(&mut fs, NAME, 1 << 20, verifier(false)).unwrap();
    assert_eq!((found.dir, found.value.0), ("lib/firmware", Kind::Packed));
}

#[test]
fn classify_reads_only_the_trailing_magic() {
    assert_eq!(admission::classify(b""), Kind::Raw);
    assert_eq!(admission::classify(b"NRF"), Kind::Raw);
    assert_eq!(admission::classify(b"NRFW"), Kind::Packed);
    assert_eq!(admission::classify(b"NRFWx"), Kind::Raw);
    assert_eq!(admission::admit(b"raw", false), Err(UnsignedRefused));
    assert_eq!(admission::admit(b"raw", true), Ok(Kind::Raw));
    assert_eq!(admission::admit(b"xNRFW", false), Ok(Kind::Packed));
}
