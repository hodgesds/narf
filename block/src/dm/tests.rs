// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Table construction, limits and mapping tests over in-memory devices.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use narf_lib::tcb_arena::{TcbArc, TcbWeak};

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{split_args, EventSink, StatusType, Table, TableBuilder, TableDevice, TableError};
use crate::dm_crypt::errno;
use crate::registry::{BlockCaps, BlockDeviceSync, BlockIoError};
use crate::topology::BlockTopology;

/// A disk in memory that can be told to fail, and records what reaches it.
pub(super) struct Disk {
    pub(super) bytes: IrqSafeSpinLock<Vec<u8>>,
    lbs: u32,
    topology: BlockTopology,
    trim: bool,
    pub(super) failing: AtomicBool,
    flushes: AtomicUsize,
    trims: IrqSafeSpinLock<Vec<(u64, u64)>>,
}

impl Disk {
    pub(super) fn new(sectors: usize, lbs: u32) -> Self {
        Self {
            bytes: IrqSafeSpinLock::new(alloc::vec![0; sectors * 512]),
            lbs,
            topology: BlockTopology::default(),
            trim: true,
            failing: AtomicBool::new(false),
            flushes: AtomicUsize::new(0),
            trims: IrqSafeSpinLock::new(Vec::new()),
        }
    }
    /// The first byte of `sector`.
    fn at(&self, sector: usize) -> u8 {
        self.bytes.lock()[sector * 512]
    }
    /// Number every sector with its own index.
    fn number(&self) {
        for (i, sector) in self.bytes.lock().chunks_mut(512).enumerate() {
            sector.fill(i as u8);
        }
    }
    fn range(&self, lba: u64, blocks: u16) -> Result<core::ops::Range<usize>, BlockIoError> {
        if self.failing.load(Ordering::Relaxed) {
            return Err(BlockIoError::DriverError);
        }
        let from = lba as usize * self.lbs as usize;
        let to = from + usize::from(blocks) * self.lbs as usize;
        if to > self.bytes.lock().len() {
            return Err(BlockIoError::OutOfRange);
        }
        Ok(from..to)
    }
}

impl BlockDeviceSync for Disk {
    fn lba_size(&self) -> u32 {
        self.lbs
    }
    fn capacity(&self) -> u64 {
        self.bytes.lock().len() as u64 / u64::from(self.lbs)
    }
    fn read(&self, lba: u64, n_blocks: u16, out: &mut [u8]) -> Result<(), BlockIoError> {
        let range = self.range(lba, n_blocks)?;
        out[..range.len()].copy_from_slice(&self.bytes.lock()[range]);
        Ok(())
    }
    fn write(&self, lba: u64, n_blocks: u16, data: &[u8]) -> Result<(), BlockIoError> {
        let range = self.range(lba, n_blocks)?;
        let n = range.len();
        self.bytes.lock()[range].copy_from_slice(&data[..n]);
        Ok(())
    }
    fn capabilities(&self) -> BlockCaps {
        BlockCaps {
            volatile_cache: true,
            fua: false,
        }
    }
    fn has_real_flush(&self) -> bool {
        true
    }
    fn flush(&self) -> Result<(), BlockIoError> {
        self.flushes.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }
    fn supports_trim(&self) -> bool {
        self.trim
    }
    fn trim(&self, lba: u64, n_blocks: u64) -> Result<(), BlockIoError> {
        self.trims.lock().push((lba, n_blocks));
        Ok(())
    }
    fn topology(&self) -> BlockTopology {
        self.topology
    }
}

/// A table line: begin, length, type and parameters.
type Line<'a> = (u64, u64, &'a str, &'a str);

/// `disks[n]` answers to `8:n`.
fn build(disks: &[TcbArc<Disk>], lines: &[Line<'_>]) -> Result<Table, TableError> {
    build_as(false, disks, lines)
}

/// [`build`], read-only or not.
pub(super) fn build_as(
    read_only: bool,
    disks: &[TcbArc<Disk>],
    lines: &[Line<'_>],
) -> Result<Table, TableError> {
    let lookup = |path: &str| -> Result<TcbArc<TableDevice>, i32> {
        let index = path
            .strip_prefix("8:")
            .and_then(|n| n.parse::<usize>().ok())
            .ok_or(errno::ENODEV)?;
        let disk = disks.get(index).ok_or(errno::ENODEV)?;
        Ok(TableDevice::new(
            disk.clone(),
            "dm-table-disk",
            (8 << 8) | index as u64,
            0,
        ))
    };
    let mut builder = TableBuilder::new(read_only, &lookup);
    for (begin, len, kind, params) in lines {
        builder.add_target(kind, *begin, *len, params)?;
    }
    builder.complete()
}

fn refusal(disks: &[TcbArc<Disk>], lines: &[Line<'_>]) -> String {
    match build(disks, lines) {
        Ok(_) => "accepted".into(),
        Err(e) => e.to_string(),
    }
}

macro_rules! check {
    ($cond:expr, $msg:literal) => {
        if !$cond {
            return TestResult::Fail($msg);
        }
    };
}

fn smoke_dm_split_args() -> TestResult {
    check!(split_args("  a\tbc \n") == ["a", "bc"], "white space");
    check!(
        split_args(r"a\ b \\c d\") == ["a b", r"\c", r"d\"],
        "quoting"
    );
    check!(split_args("").is_empty(), "empty parameters");
    TestResult::Pass
}
kernel_test_in!("block/dm", smoke_dm_split_args);

/// Two linear segments on two disks: an LV that was extended onto a second
/// PV. I/O crossing the boundary reaches both.
fn smoke_dm_linear_segments() -> TestResult {
    let disks = [
        TcbArc::new(Disk::new(64, 512)),
        TcbArc::new(Disk::new(64, 512)),
    ];
    disks[0].number();
    disks[1].number();
    let table = match build(
        &disks,
        &[(0, 16, "linear", "8:0 8"), (16, 24, "linear", "8:1 32")],
    ) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("two segment table refused"),
    };
    check!(
        table.sectors() == 40 && table.target_count() == 2,
        "geometry"
    );
    let mut buf = [0u8; 4 * 512];
    check!(table.read(14, &mut buf).is_ok(), "read across segments");
    let seen: Vec<u8> = buf.chunks(512).map(|s| s[0]).collect();
    check!(seen == [22, 23, 32, 33], "segment boundary mapping");
    check!(
        table.write(15, &[0xee; 1024], false).is_ok(),
        "write across segments"
    );
    check!(
        disks[0].at(23) == 0xee && disks[1].at(32) == 0xee && disks[1].at(33) == 33,
        "write landed elsewhere"
    );
    check!(
        table.read(39, &mut buf) == Err(BlockIoError::OutOfRange),
        "read past the end"
    );
    check!(table.supports_discards(), "discards");
    check!(table.discard(12, 10).is_ok(), "discard across segments");
    check!(
        *disks[0].trims.lock() == [(20, 4)] && *disks[1].trims.lock() == [(32, 6)],
        "discard mapping"
    );
    check!(table.flush().is_ok(), "flush");
    check!(
        disks.iter().all(|d| d.flushes.load(Ordering::Relaxed) == 1),
        "a flush must reach every device"
    );
    let status = table.status(StatusType::Table);
    check!(
        status[0].text == "8:0 8" && status[1].text == "8:1 32" && status[1].begin == 16,
        "table lines"
    );
    check!(
        table
            .status(StatusType::Info)
            .iter()
            .all(|s| s.text.is_empty()),
        "linear has no runtime status"
    );
    TestResult::Pass
}
kernel_test_in!("block/dm", smoke_dm_linear_segments);

/// The striped map against a model that deals the sectors one by one, with
/// a chunk and a stripe count that are not powers of two.
fn smoke_dm_striped_mapping() -> TestResult {
    let disks: Vec<TcbArc<Disk>> = (0..3).map(|_| TcbArc::new(Disk::new(64, 512))).collect();
    let table = match build(&disks, &[(0, 90, "striped", "3 5 8:0 1 8:1 2 8:2 3")]) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("striped table refused"),
    };
    let mut data = alloc::vec![0u8; 90 * 512];
    for (i, sector) in data.chunks_mut(512).enumerate() {
        sector.fill(i as u8 + 1);
    }
    check!(table.write(0, &data, false).is_ok(), "write");
    for sector in 0..90usize {
        let (chunk, within) = (sector / 5, sector % 5);
        let (disk, row) = (chunk % 3, chunk / 3);
        check!(
            disks[disk].at(disk + 1 + row * 5 + within) == sector as u8 + 1,
            "sector on the wrong stripe"
        );
    }
    let mut back = alloc::vec![0u8; 40 * 512];
    check!(
        table.read(7, &mut back).is_ok() && back[..] == data[7 * 512..47 * 512],
        "unaligned read"
    );
    // Sectors 7..23: chunk 1 from its third sector, chunks 2 and 3, and
    // three sectors of chunk 4.
    check!(table.discard(7, 16).is_ok(), "discard");
    check!(
        *disks[0].trims.lock() == [(1 + 5, 5)]
            && *disks[1].trims.lock() == [(2 + 2, 6)]
            && *disks[2].trims.lock() == [(3, 5)],
        "discard is one range per stripe"
    );
    let limits = match table.calculate_limits() {
        Ok(l) => l,
        Err(_) => return TestResult::Fail("striped limits"),
    };
    check!(
        limits.io_min == 5 * 512 && limits.io_opt == 15 * 512,
        "io hints"
    );
    check!(
        table.status(StatusType::Table)[0].text == "3 5 8:0 1 8:1 2 8:2 3",
        "table line"
    );
    TestResult::Pass
}
kernel_test_in!("block/dm", smoke_dm_striped_mapping);

struct Counter(AtomicUsize);
impl EventSink for Counter {
    fn table_event(&self) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }
}

/// A failing disk marks its stripe dead and raises events up to the
/// threshold.
fn smoke_dm_striped_errors() -> TestResult {
    let disks = [
        TcbArc::new(Disk::new(64, 512)),
        TcbArc::new(Disk::new(64, 512)),
    ];
    let table = match build(&disks, &[(0, 64, "striped", "2 8 8:0 0 8:1 0")]) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("striped table refused"),
    };
    check!(
        table.status(StatusType::Info)[0].text == "2 8:0 8:1 1 AA",
        "healthy status"
    );
    let counter = TcbArc::new(Counter(AtomicUsize::new(0)));
    let weak: TcbWeak<Counter> = TcbArc::downgrade(&counter);
    table.set_event_sink(Some(weak));
    disks[1].failing.store(true, Ordering::Relaxed);
    let mut buf = [0u8; 512];
    check!(table.read(0, &mut buf).is_ok(), "healthy stripe");
    for _ in 0..20 {
        check!(
            table.read(8, &mut buf) == Err(BlockIoError::DriverError),
            "failing stripe"
        );
    }
    check!(
        table.status(StatusType::Info)[0].text == "2 8:0 8:1 1 AD",
        "failed status"
    );
    check!(
        counter.0.load(Ordering::Relaxed) == 14,
        "events stop at the error threshold"
    );
    TestResult::Pass
}
kernel_test_in!("block/dm", smoke_dm_striped_errors);

fn smoke_dm_zero_and_error() -> TestResult {
    let disks = [TcbArc::new(Disk::new(64, 512))];
    let table = match build(
        &disks,
        &[
            (0, 8, "zero", ""),
            (8, 8, "error", ""),
            (16, 8, "error", "8:0 0"),
        ],
    ) {
        Ok(t) => t,
        Err(_) => return TestResult::Fail("table refused"),
    };
    let mut buf = [0xffu8; 1024];
    check!(table.write(0, &buf, true).is_ok(), "zero drops writes");
    check!(
        table.read(0, &mut buf).is_ok() && buf.iter().all(|b| *b == 0),
        "zero reads zeroes"
    );
    check!(table.discard(0, 8).is_ok(), "zero drops discards");
    check!(
        table.read(7, &mut buf) == Err(BlockIoError::DriverError)
            && table.write(8, &buf, false) == Err(BlockIoError::DriverError)
            && table.discard(8, 1) == Err(BlockIoError::DriverError),
        "error target let something through"
    );
    check!(table.supports_discards(), "both take discards");
    check!(table.devices().len() == 1, "error's device is a dependency");
    check!(
        table.flush().is_ok() && disks[0].flushes.load(Ordering::Relaxed) == 0,
        "error sends no flush down"
    );
    check!(
        !table.capabilities().volatile_cache,
        "no cache to flush below zero and error"
    );
    TestResult::Pass
}
kernel_test_in!("block/dm", smoke_dm_zero_and_error);

/// Linux's messages for refused tables.
fn smoke_dm_table_refusals() -> TestResult {
    let disks = [TcbArc::new(Disk::new(64, 512))];
    let cases: [(&[Line<'_>], &str); 19] = [
        (&[], "no targets specified (-22)"),
        (&[(0, 0, "zero", "")], "zero-length target (-22)"),
        (&[(0, u64::MAX, "zero", "")], "too large device (-22)"),
        (&[(8, 8, "zero", "")], "zero: Gap in table (-22)"),
        (
            &[(0, 8, "zero", ""), (9, 8, "zero", "")],
            "zero: Gap in table (-22)",
        ),
        (&[(0, 8, "mirror", "")], "mirror: unknown target type (-22)"),
        (&[(0, 8, "zero", "x")], "zero: No arguments required (-22)"),
        (
            &[(0, 8, "linear", "8:0")],
            "linear: Invalid argument count (-22)",
        ),
        (
            &[(0, 8, "linear", "8:0 1k")],
            "linear: Invalid device sector (-22)",
        ),
        (
            &[(0, 8, "linear", "8:9 0")],
            "linear: Device lookup failed (-19)",
        ),
        (
            &[(0, 8, "error", "8:0 -1")],
            "error: Invalid device sector (-22)",
        ),
        (
            &[(0, 8, "striped", "2")],
            "striped: Not enough arguments (-22)",
        ),
        (
            &[(0, 8, "striped", "0 8")],
            "striped: Invalid stripe count (-22)",
        ),
        (
            &[(0, 8, "striped", "1 0 8:0 0")],
            "striped: Invalid chunk_size (-22)",
        ),
        (
            &[(0, 9, "striped", "2 4 8:0 0 8:0 32")],
            "striped: Target length not divisible by number of stripes (-22)",
        ),
        (
            &[(0, 12, "striped", "2 4 8:0 0 8:0 32")],
            "striped: Target length not divisible by chunk size (-22)",
        ),
        (
            &[(0, 16, "striped", "2 4 8:0 0")],
            "striped: Not enough destinations specified (-22)",
        ),
        (
            &[(0, 16, "striped", "2 4 8:0 0 8:7 0")],
            "striped: Couldn't parse stripe destination (-19)",
        ),
        (
            &[(0, 16, "striped", "2 4 8:0 0 8:0 x")],
            "striped: Couldn't parse stripe destination (-22)",
        ),
    ];
    for (lines, expected) in cases {
        if refusal(&disks, lines) != expected {
            return TestResult::Fail(expected);
        }
    }
    TestResult::Pass
}
kernel_test_in!("block/dm", smoke_dm_table_refusals);

/// The checks a table meets when it is bound: ranges inside the devices,
/// block sizes that agree, and stacked topology.
fn smoke_dm_limits() -> TestResult {
    let mut coarse = Disk::new(256, 4096);
    coarse.topology.rotational = true;
    let mut advanced = Disk::new(256, 512);
    advanced.topology.physical_block_size = 4096;
    advanced.topology.start_sector = 1;
    advanced.trim = false;
    let disks = [
        TcbArc::new(Disk::new(256, 512)),
        TcbArc::new(coarse),
        TcbArc::new(advanced),
    ];
    let bind = |lines: &[Line<'_>]| {
        build(&disks, lines).and_then(|t| t.calculate_limits().map(|l| (t, l)))
    };
    let message = |lines: &[Line<'_>]| bind(lines).err().map(|e| e.message);
    check!(
        message(&[(0, 257, "linear", "8:0 0")]) == Some("device too small for target")
            && message(&[(0, 8, "linear", "8:0 249")]) == Some("device too small for target")
            && message(&[(0, 8, "linear", "8:2 18446744073709551615")])
                == Some("device too small for target"),
        "range past the device"
    );
    let empty = |lines: &[Line<'_>]| build(&disks, lines).is_ok_and(|t| t.has_no_data_devices());
    check!(
        empty(&[(0, 8, "error", ""), (8, 8, "error", "")])
            && !empty(&[(0, 8, "error", ""), (8, 8, "zero", "")])
            && !empty(&[(0, 8, "error", "8:0 0")]),
        "tables without data devices"
    );
    check!(
        message(&[(0, 8, "linear", "8:1 4")])
            == Some("start not aligned to h/w logical block size"),
        "misaligned start"
    );
    check!(
        message(&[(0, 12, "linear", "8:1 0")]) == Some("len not aligned to h/w logical block size"),
        "misaligned length"
    );
    // A 4 KiB request would straddle a boundary at sector 4.
    check!(
        message(&[(0, 4, "linear", "8:0 0"), (4, 16, "linear", "8:1 0")])
            == Some("table line not aligned to h/w logical block size"),
        "targets not aligned to the block size"
    );
    let Ok((table, limits)) = bind(&[(0, 8, "linear", "8:0 0"), (8, 16, "linear", "8:1 8")]) else {
        return TestResult::Fail("512 and 4096 byte devices refused");
    };
    check!(
        limits.logical_block_size == 4096 && limits.physical_block_size == 4096,
        "block size is the largest"
    );
    check!(table.is_rotational(), "one rotating device is enough");
    let Ok((table, limits)) = bind(&[(0, 8, "linear", "8:2 0")]) else {
        return TestResult::Fail("512e device refused");
    };
    check!(
        limits.physical_block_size == 4096 && limits.alignment_offset == 7 * 512,
        "alignment of a window that starts at sector 1"
    );
    check!(!table.supports_discards(), "device without discard");
    TestResult::Pass
}
kernel_test_in!("block/dm", smoke_dm_limits);

/// A mapped device has the largest block of the disks under it, also above
/// the page, and its requests are whole blocks of each.
fn smoke_dm_limits_large_blocks() -> TestResult {
    let disks = [
        TcbArc::new(Disk::new(512, 512)),
        TcbArc::new(Disk::new(512, 16384)),
        TcbArc::new(Disk::new(512, 65536)),
    ];
    let bind = |lines: &[Line<'_>]| {
        build(&disks, lines).and_then(|t| t.calculate_limits().map(|l| (t, l)))
    };
    check!(
        bind(&[(0, 32, "linear", "8:1 8")]).err().map(|e| e.message)
            == Some("start not aligned to h/w logical block size"),
        "misaligned start"
    );
    let Ok((table, limits)) = bind(&[
        (0, 128, "linear", "8:1 32"),
        (128, 128, "linear", "8:2 128"),
    ]) else {
        return TestResult::Fail("large blocks refused");
    };
    check!(
        limits.logical_block_size == 65536
            && limits.physical_block_size == 65536
            && limits.io_min == 65536
            && limits.max_hw_sectors % 128 == 0,
        "stacked limits"
    );
    for disk in &disks {
        disk.number();
    }
    let mut out = alloc::vec![0u8; 256 * 512];
    check!(
        table.read(0, &mut out).is_ok() && out[0] == 32 && out[128 * 512] == 128,
        "read over both targets"
    );
    check!(
        table.write(128, &alloc::vec![0xee; 65536], false).is_ok()
            && disks[2].at(127) == 127
            && disks[2].at(128) == 0xee
            && disks[2].at(255) == 0xee
            && disks[2].at(256) == 0,
        "a write of one block"
    );
    check!(
        bind(&[(0, 256, "striped", "2 128 8:0 0 8:2 0")])
            .is_ok_and(|(_, l)| l.logical_block_size == 65536 && l.io_opt == 131072),
        "stripes of 64 KiB"
    );
    TestResult::Pass
}
kernel_test_in!("block/dm", smoke_dm_limits_large_blocks);
