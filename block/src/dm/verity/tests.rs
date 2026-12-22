// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Verification, corruption handling and repair over in-memory devices. The
//! root digests were computed from the documented format
//! (Documentation/admin-guide/device-mapper/verity.rst) outside the kernel.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;

use narf_crypto::api;
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::super::tests::{build_as, Disk};
use super::super::{EventSink, StatusType, Table};
use super::reed_solomon::{self, alpha, mul, N};
use crate::registry::BlockIoError;
use core::sync::atomic::Ordering;

const SIZE: usize = 512;
const BLOCKS: usize = 260;
/// 17, 2 and 1 blocks of sixteen digests each.
const HASH_BLOCKS: usize = 20;
/// The tree starts here on the hash device.
const HASH_START: usize = 1;
const SALT: &str = "000102030405060708090a0b0c0d0e0f";
const SHA256_ROOT: &str = "24d2aa5da9ca832a0c7873438686cff6802a6836ecf4d2bffd078bedfd615968";
const SHA1_ROOT: &str = "0324b9918c42229e40be6ba417cd7416fe0cf5a0";
const SHA1_V0_ROOT: &str = "61b04b9126f34c8116876de8aeb169e588c0faf1";
/// The one block of zeroes in the fixture.
const ZERO_BLOCK: usize = 73;
const ROOTS: usize = 2;

macro_rules! check {
    ($cond:expr, $msg:literal) => {
        if !$cond {
            return Err($msg);
        }
    };
}

fn verdict(result: Result<(), &'static str>) -> TestResult {
    match result {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}

fn byte_of(block: usize) -> u8 {
    (block * 7 + 1) as u8
}

/// A data device (`8:0`), its hash device (`8:1`) and a parity device
/// (`8:2`).
struct Image {
    disks: [Arc<Disk>; 3],
    root: String,
    alg: &'static str,
    version: u8,
}

impl Image {
    fn new(alg: &'static str, version: u8) -> Option<Self> {
        let tfm = api::alloc_hash(alg).ok()?;
        let salt: Vec<u8> = (0..16).collect();
        let digest = |block: &[u8]| {
            let message = if version == 0 {
                [block, &salt[..]].concat()
            } else {
                [&salt[..], block].concat()
            };
            tfm.digest_sync(&message).ok()
        };
        let disks = [BLOCKS, HASH_START + HASH_BLOCKS, 8].map(|n| Arc::new(Disk::new(n, 512)));
        let mut below = Vec::new();
        for (i, block) in disks[0].bytes.lock().chunks_mut(SIZE).enumerate() {
            block.fill(byte_of(i));
            below.push(digest(block)?);
        }
        // Lowest level first; the device holds the highest first.
        let slot = if version == 0 {
            below[0].len()
        } else {
            SIZE / 16
        };
        let mut levels = Vec::new();
        while below.len() > 1 {
            let mut level = Vec::new();
            for digests in below.chunks(16) {
                let mut block = alloc::vec![0u8; SIZE];
                for (place, digest) in block.chunks_mut(slot).zip(digests) {
                    place[..digest.len()].copy_from_slice(digest);
                }
                level.push(block);
            }
            below = level.iter().map(|b| digest(b)).collect::<Option<_>>()?;
            levels.push(level);
        }
        let tree: Vec<u8> = levels.into_iter().rev().flatten().flatten().collect();
        disks[1].bytes.lock()[HASH_START * SIZE..].copy_from_slice(&tree);
        let root = below[0].iter().map(|b| format!("{b:02x}")).collect();
        Some(Self {
            disks,
            root,
            alg,
            version,
        })
    }

    fn line(&self, options: &str) -> String {
        format!(
            "{} 8:0 8:1 512 512 {BLOCKS} {HASH_START} {} {} {SALT}{options}",
            self.version, self.alg, self.root
        )
    }

    fn table(&self, options: &str) -> Result<Table, &'static str> {
        let line = self.line(options);
        build_as(
            true,
            &self.disks,
            &[(0, BLOCKS as u64, "verity", line.as_str())],
        )
        .map_err(|_| "verity table refused")
    }

    /// Damage `block` of device `disk`.
    fn damage(&self, disk: usize, block: usize) {
        for byte in &mut self.disks[disk].bytes.lock()[block * SIZE..][..SIZE] {
            *byte ^= 0x5a;
        }
    }

    /// `veritysetup format --fec-device`: parity over the data and the tree.
    fn add_parity(&self) -> &'static str {
        let mut run = self.disks[0].bytes.lock().clone();
        run.extend_from_slice(&self.disks[1].bytes.lock()[HASH_START * SIZE..]);
        let columns = N - ROOTS;
        let round = (BLOCKS + HASH_BLOCKS).div_ceil(columns) * SIZE;
        let mut parity = self.disks[2].bytes.lock();
        for row in 0..round {
            let message = (0..columns).map(|c| run.get(c * round + row).copied().unwrap_or(0));
            let at = SIZE + row * ROOTS;
            parity[at..at + ROOTS].copy_from_slice(&encode(message, ROOTS));
        }
        " 8 use_fec_from_device 8:2 fec_blocks 280 fec_start 1 fec_roots 2"
    }
}

/// `encode_rs8`: the remainder of the message, times x^roots, by the
/// generator.
fn encode(message: impl Iterator<Item = u8>, roots: usize) -> Vec<u8> {
    // Highest coefficient first; the leading one is implied by the division.
    let mut generator = alloc::vec![1u8];
    for i in 0..roots {
        let mut next = generator.clone();
        next.push(0);
        for (j, c) in generator.iter().enumerate() {
            next[j + 1] ^= mul(*c, alpha(i));
        }
        generator = next;
    }
    let mut rest = alloc::vec![0u8; roots];
    for byte in message {
        let factor = byte ^ rest[0];
        rest.rotate_left(1);
        rest[roots - 1] = 0;
        for (r, g) in rest.iter_mut().zip(&generator[1..]) {
            *r ^= mul(*g, factor);
        }
    }
    rest
}

fn read(table: &Table, block: usize) -> Result<u8, BlockIoError> {
    let mut out = [0u8; SIZE];
    table.read(block as u64, &mut out)?;
    Ok(out[0])
}

fn status(table: &Table, kind: StatusType) -> String {
    table.status(kind)[0].text.clone()
}

/// Every block of a good image reads, in one request and one by one, and the
/// table line comes back as given.
fn good_images() -> Result<(), &'static str> {
    for (alg, version, root) in [
        ("sha256", 1, SHA256_ROOT),
        ("sha1", 1, SHA1_ROOT),
        ("sha1", 0, SHA1_V0_ROOT),
    ] {
        let image = Image::new(alg, version).ok_or("hash algorithm missing")?;
        check!(image.root == root, "the fixture's root digest");
        let table = image.table("")?;
        let mut all = alloc::vec![0u8; BLOCKS * SIZE];
        check!(table.read(0, &mut all).is_ok(), "read of the whole device");
        check!(all == *image.disks[0].bytes.lock(), "data returned");
        check!(
            (0..BLOCKS).all(|b| read(&table, b) == Ok(byte_of(b))),
            "single blocks"
        );
        check!(status(&table, StatusType::Info) == "V", "status");
        check!(
            status(&table, StatusType::Table) == image.line(""),
            "table line"
        );
        let limits = table.calculate_limits().map_err(|_| "limits")?;
        check!(limits.logical_block_size == 512, "block size");
        check!(
            table.write(0, &all[..SIZE], false).is_err() && !table.supports_discards(),
            "verity takes no writes"
        );
        check!(
            table.immutable_type() == Some("verity") && table.devices().len() == 2,
            "type and devices"
        );
    }
    Ok(())
}
fn smoke_dm_verity_good_images() -> TestResult {
    verdict(good_images())
}
kernel_test_in!("block/dm", smoke_dm_verity_good_images);

struct Uevents(IrqSafeSpinLock<Vec<String>>);
impl EventSink for Uevents {
    fn table_event(&self) {}
    fn uevent(&self, key: &str, value: &str) {
        self.0.lock().push(format!("{key}={value}"));
    }
}

fn corruption() -> Result<(), &'static str> {
    let image = Image::new("sha256", 1).ok_or("sha256")?;
    let events = Arc::new(Uevents(IrqSafeSpinLock::new(Vec::new())));
    let table = image.table("")?;
    let sink: Weak<Uevents> = Arc::downgrade(&events);
    table.set_event_sink(Some(sink));
    image.damage(0, 5);
    check!(
        read(&table, 5) == Err(BlockIoError::DriverError)
            && read(&table, 4) == Ok(byte_of(4))
            && read(&table, 6) == Ok(byte_of(6)),
        "only the damaged block fails"
    );
    check!(status(&table, StatusType::Info) == "C", "status");
    check!(
        *events.0.lock() == ["DM_VERITY_ERR_BLOCK_NR=0,5"],
        "uevent of a data block"
    );
    // The seventeenth lowest hash block, for data blocks 256 to 259.
    let table = image.table("")?;
    let sink: Weak<Uevents> = Arc::downgrade(&events);
    table.set_event_sink(Some(sink));
    let hash_block = HASH_START + 1 + 2 + 16;
    image.damage(1, hash_block);
    check!(
        read(&table, 256).is_err() && read(&table, 255) == Ok(byte_of(255)),
        "a damaged hash block"
    );
    let expected = format!("DM_VERITY_ERR_BLOCK_NR=1,{hash_block}");
    check!(
        events.0.lock().last() == Some(&expected),
        "uevent of a hash block"
    );
    // A verified hash block is kept until the device is suspended.
    image.damage(1, hash_block);
    check!(read(&table, 256).is_ok(), "hash block restored");
    image.damage(1, hash_block);
    check!(read(&table, 257).is_ok(), "hash block not kept");
    table.postsuspend();
    check!(read(&table, 257).is_err(), "suspension did not drop it");

    let table = image.table(" 1 ignore_corruption")?;
    check!(
        read(&table, 5) == Ok(byte_of(5) ^ 0x5a) && status(&table, StatusType::Info) == "C",
        "ignore_corruption"
    );
    Ok(())
}
fn smoke_dm_verity_corruption() -> TestResult {
    verdict(corruption())
}
kernel_test_in!("block/dm", smoke_dm_verity_corruption);

fn features() -> Result<(), &'static str> {
    let image = Image::new("sha256", 1).ok_or("sha256")?;
    let options = " 3 ignore_zero_blocks check_at_most_once try_verify_in_tasklet";
    let table = image.table(options)?;
    check!(
        status(&table, StatusType::Table) == image.line(options),
        "table line with options"
    );
    // Only another verity table, or one of errors, may take its place.
    for (kind, params, may) in [("linear", "8:0 0", false), ("error", "", true)] {
        let other = build_as(true, &image.disks, &[(0, 8, kind, params)])
            .map_err(|_| "replacement table")?;
        check!(other.may_replace("verity") == may, "immutable type");
    }
    check!(table.may_replace("verity"), "same type");
    // The tree says zeroes, so the device is not believed.
    image.damage(0, ZERO_BLOCK);
    check!(read(&table, ZERO_BLOCK) == Ok(0), "ignore_zero_blocks");
    // Verified once, not again.
    check!(read(&table, 9) == Ok(byte_of(9)), "first read");
    image.damage(0, 9);
    check!(
        read(&table, 9) == Ok(byte_of(9) ^ 0x5a),
        "check_at_most_once"
    );
    Ok(())
}
fn smoke_dm_verity_features() -> TestResult {
    verdict(features())
}
kernel_test_in!("block/dm", smoke_dm_verity_features);

fn repair() -> Result<(), &'static str> {
    let image = Image::new("sha256", 1).ok_or("sha256")?;
    let options = image.add_parity();
    let table = image.table(options)?;
    check!(
        status(&table, StatusType::Table) == image.line(options) && table.devices().len() == 3,
        "table line with parity"
    );
    // Rows are block numbers modulo the two rounds. In row 0: one bad data
    // block is found by the code alone, two need the hashes to point.
    image.damage(0, 100);
    check!(read(&table, 100) == Ok(byte_of(100)), "one bad block");
    image.damage(0, 102);
    check!(
        read(&table, 102) == Ok(byte_of(102)) && read(&table, 100) == Ok(byte_of(100)),
        "two bad blocks in a row"
    );
    // The damaged tree root, block 260 of the run, would be a third.
    let table = image.table(options)?;
    image.damage(1, HASH_START);
    check!(read(&table, 1).is_err(), "three bad blocks in a row");
    check!(status(&table, StatusType::Info) == "C", "status");
    image.damage(0, 100);
    image.damage(0, 102);
    check!(
        read(&table, 1) == Ok(byte_of(1)),
        "a hash block is repaired"
    );
    // An unreadable data device is all erasures, more than the parity bears.
    image.disks[0].failing.store(true, Ordering::Relaxed);
    check!(read(&table, 7).is_err(), "nothing to repair from");
    image.disks[0].failing.store(false, Ordering::Relaxed);
    check!(read(&table, 7) == Ok(byte_of(7)), "device back");
    Ok(())
}
fn smoke_dm_verity_repair() -> TestResult {
    verdict(repair())
}
kernel_test_in!("block/dm", smoke_dm_verity_repair);

fn refusals() -> Result<(), &'static str> {
    let image = Image::new("sha256", 1).ok_or("sha256")?;
    let len = BLOCKS as u64;
    let message = |read_only, lines: &[(u64, u64, &str, &str)]| match build_as(
        read_only,
        &image.disks,
        lines,
    ) {
        Ok(_) => "accepted".to_string(),
        Err(e) => e.to_string(),
    };
    let good = image.line("");
    if message(false, &[(0, len, "verity", good.as_str())])
        != "verity: Device must be readonly (-22)"
    {
        return Err("writable table");
    }
    if message(
        true,
        &[(0, len, "verity", good.as_str()), (len, 8, "zero", "")],
    ) != "zero: immutable target type cannot be mixed with other target types (-22)"
    {
        return Err("verity mixed with zero");
    }
    // Replace argument `index` of a good line.
    let with = |index: usize, value: &str| {
        let mut argv: Vec<&str> = good.split(' ').collect();
        argv[index] = value;
        argv.join(" ")
    };
    let short = &SHA256_ROOT[2..];
    let cases = [
        (with(0, "2"), "Invalid version (-22)"),
        (with(1, "8:9"), "Data device lookup failed (-19)"),
        (with(2, "8:9"), "Hash device lookup failed (-19)"),
        (with(3, "768"), "Invalid data device block size (-22)"),
        (with(3, "8192"), "Invalid data device block size (-22)"),
        (with(4, "256"), "Invalid hash device block size (-22)"),
        (with(5, "x"), "Invalid data blocks (-22)"),
        (with(5, "259"), "Data device is too small (-22)"),
        (with(6, "-1"), "Invalid hash start (-22)"),
        (with(6, "2"), "Hash device is too small (-7)"),
        (
            with(6, "18446744073709551"),
            "Hash device is too small (-7)",
        ),
        (with(7, "no-such"), "Cannot initialize hash function (-2)"),
        (with(8, short), "Invalid root digest (-22)"),
        (with(9, "123"), "Invalid salt (-22)"),
        (image.line(" x"), "Invalid number of feature args (-22)"),
        (
            image.line(" 2 ignore_zero_blocks"),
            "Invalid number of feature args (-22)",
        ),
        (
            image.line(" 1 bogus"),
            "Unrecognized verity feature request (-22)",
        ),
        (
            image.line(" 2 root_hash_sig_key_desc key"),
            "Unrecognized verity feature request (-22)",
        ),
        (
            image.line(" 2 ignore_corruption panic_on_corruption"),
            "Conflicting error handling parameters (-22)",
        ),
        (
            image.line(" 1 fec_roots"),
            "FEC feature arguments require a value (-22)",
        ),
        (image.line(" 2 fec_roots 25"), "Invalid fec_roots (-22)"),
        (
            image.line(" 2 use_fec_from_device 8:2"),
            "Missing fec_roots (-22)",
        ),
        (
            image.line(" 4 use_fec_from_device 8:2 fec_roots 2"),
            "Missing fec_blocks (-22)",
        ),
        (
            image.line(" 6 use_fec_from_device 8:2 fec_roots 2 fec_blocks 279"),
            "Invalid fec_blocks (-22)",
        ),
        (
            image.line(" 6 use_fec_from_device 8:2 fec_roots 2 fec_blocks 281"),
            "Hash device is too small for fec_blocks (-7)",
        ),
        (
            image.line(" 8 use_fec_from_device 8:2 fec_roots 2 fec_blocks 280 fec_start 5"),
            "FEC device is too small (-7)",
        ),
    ];
    for (line, expected) in &cases {
        if message(true, &[(0, len, "verity", line.as_str())]) != format!("verity: {expected}") {
            return Err(*expected);
        }
    }
    Ok(())
}
fn smoke_dm_verity_refusals() -> TestResult {
    verdict(refusals())
}
kernel_test_in!("block/dm", smoke_dm_verity_refusals);

fn reed_solomon_code() -> Result<(), &'static str> {
    // The version 1-M QR code of "HELLO WORLD" (ISO/IEC 18004), which uses
    // the same field and generator.
    let hello = [
        32, 91, 11, 120, 209, 114, 220, 77, 67, 64, 236, 17, 236, 17, 236, 17,
    ];
    check!(
        encode(hello.into_iter(), 10) == [196, 35, 39, 119, 235, 215, 231, 226, 93, 23],
        "known parity"
    );
    const PARITY: usize = 8;
    let mut good = [0u8; N];
    for (i, byte) in good[..N - PARITY].iter_mut().enumerate() {
        *byte = (i * 31 + 5) as u8;
    }
    let parity = encode(good[..N - PARITY].iter().copied(), PARITY);
    good[N - PARITY..].copy_from_slice(&parity);
    // Positions that are wrong, how many of them are known, and whether the
    // code can still tell.
    let cases: [(&[usize], usize, bool); 6] = [
        (&[], 0, true),
        (&[254], 0, true),
        (&[0, 17, 200, 250], 0, true),
        (&[1, 2, 3, 4, 5, 6, 7, 8], 8, true),
        (&[9, 99, 199, 249, 30], 2, true),
        (&[0, 17, 100, 200, 250], 0, false),
    ];
    for (wrong, known, possible) in cases {
        let mut code = good;
        for (i, position) in wrong.iter().enumerate() {
            code[*position] ^= 0x31 + i as u8;
        }
        let corrected = reed_solomon::decode(&mut code, PARITY, &wrong[..known]);
        if possible {
            check!(corrected == Some(wrong.len()) && code == good, "correction");
        } else {
            check!(code != good, "five errors with parity for four");
        }
    }
    // An erasure that was right after all is no correction.
    let mut code = good;
    check!(
        reed_solomon::decode(&mut code, PARITY, &[3]) == Some(0) && code == good,
        "needless erasure"
    );
    Ok(())
}
fn smoke_dm_verity_reed_solomon() -> TestResult {
    verdict(reed_solomon_code())
}
kernel_test_in!("block/dm", smoke_dm_verity_reed_solomon);
