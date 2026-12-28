// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Device-request reproducers for FAT I/O: sequential read, overwrite,
//! append on a fragmented and nearly full volume, an unknown FSInfo
//! next-free hint, fsync durability, and writes that fail partway (out of
//! space, or a device error from [`CountingDevice`]'s failing LBA).
//!
//! The tests count the requests a [`CountingDevice`] receives and never
//! time them: wall-clock claims need the statistical protocol in
//! `verification/`. The bounds are the request shapes Linux produces for
//! the same work. Related Linux source (v7.1-rc5): `fs/fat/fatent.c`
//! (`fat_ent_read`, `fat_alloc_clusters`, `fat_free_clusters`,
//! `fat_mirror_bhs`, `fat_ent_reada`), `fs/fat/cache.c`
//! (`fat_get_cluster`), `fs/fat/misc.c` (`fat_clusters_flush`) and
//! `fs/fat/file.c` (`fat_file_fsync`): FAT blocks are read once into the
//! buffer cache, entries change in memory, every FAT copy is written back
//! from the dirty buffers, FSInfo is written at sync, and fsync ends with
//! one device cache flush.

use alloc::collections::BTreeMap;
use alloc::sync::Arc;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicU64, Ordering};

use narf_block::{
    BlockCompletion, BlockDevice, BlockError, BlockFeature, BlockOp, BlockRequest, CancelResult,
    LbaRange,
};
use narf_filesystem::{FileOps, FsInstance};
use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::id::DomainId;
use narf_lib::sync::IrqSafeSpinLock;

use super::drive;
use crate::volume::FatVolume;
use crate::FatVersion;
use narf_lib::tcb_arena::TcbArc;

const LBS: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum IoKind {
    Read,
    Write { fua: bool },
    Flush,
}

#[derive(Clone, Copy, Debug)]
struct IoRecord {
    kind: IoKind,
    lba: u64,
    blocks: u32,
}

/// Sparse RAM block device: completes every request inside `submit` and
/// logs it, flushes included. Sectors never written read as zero, so a
/// FAT32 geometry costs only the sectors a fixture touches. A write
/// covering `fail_lba` fails with `IOError` and stores nothing.
struct CountingDevice {
    sectors: IrqSafeSpinLock<BTreeMap<u64, Vec<u8>>>,
    log: IrqSafeSpinLock<Vec<IoRecord>>,
    capacity: u64,
    fail_lba: AtomicU64,
}

impl CountingDevice {
    fn new(capacity: u64) -> Arc<Self> {
        Arc::new(Self {
            sectors: IrqSafeSpinLock::new(BTreeMap::new()),
            log: IrqSafeSpinLock::new(Vec::new()),
            capacity,
            fail_lba: AtomicU64::new(u64::MAX),
        })
    }

    /// Fail every later write that covers `lba`; `u64::MAX` fails none.
    fn fail_writes_at(&self, lba: u64) {
        self.fail_lba.store(lba, Ordering::Relaxed);
    }

    /// Store `bytes` from `lba` on, zero-padding the last sector.
    fn put(&self, lba: u64, bytes: &[u8]) {
        let mut sectors = self.sectors.lock();
        for (i, chunk) in bytes.chunks(LBS).enumerate() {
            let mut sector = vec![0u8; LBS];
            sector[..chunk.len()].copy_from_slice(chunk);
            sectors.insert(lba + i as u64, sector);
        }
    }

    fn sector(&self, lba: u64) -> Vec<u8> {
        self.sectors
            .lock()
            .get(&lba)
            .cloned()
            .unwrap_or_else(|| vec![0u8; LBS])
    }

    fn mark(&self) -> usize {
        self.log.lock().len()
    }

    fn since(&self, mark: usize) -> Vec<IoRecord> {
        self.log.lock()[mark..].to_vec()
    }

    fn transfer(&self, req: &BlockRequest) -> Result<(), BlockError> {
        let buffer = narf_io::resolve_cap(&req.buffer).ok_or(BlockError::PermissionDenied)?;
        let end = req
            .lba
            .checked_add(u64::from(req.blocks))
            .ok_or(BlockError::InvalidRange)?;
        let span = req.blocks as usize * LBS;
        if end > self.capacity || buffer.len() < span {
            return Err(BlockError::InvalidRange);
        }
        match req.op {
            BlockOp::Read => {
                // SAFETY: the registry keeps the DMA buffer alive for the
                // `Arc` held here, and it is at least `span` bytes (checked
                // above); the identity-mapped bytes are this request's.
                let dst = unsafe { core::slice::from_raw_parts_mut(buffer.as_mut_ptr(), span) };
                for (i, out) in dst.chunks_exact_mut(LBS).enumerate() {
                    out.copy_from_slice(&self.sector(req.lba + i as u64));
                }
                Ok(())
            }
            BlockOp::Write { .. }
                if (req.lba..end).contains(&self.fail_lba.load(Ordering::Relaxed)) =>
            {
                Err(BlockError::IOError)
            }
            BlockOp::Write { .. } => {
                // SAFETY: as for the read arm.
                let src = unsafe { core::slice::from_raw_parts(buffer.as_ptr(), span) };
                self.put(req.lba, src);
                Ok(())
            }
            BlockOp::WriteZeroes => {
                self.put(req.lba, &vec![0u8; span]);
                Ok(())
            }
            BlockOp::Trim => Ok(()),
        }
    }
}

impl BlockDevice for CountingDevice {
    fn logical_block_size(&self) -> u32 {
        LBS as u32
    }
    fn physical_block_size(&self) -> u32 {
        LBS as u32
    }
    fn capacity_blocks(&self) -> u64 {
        self.capacity
    }
    fn supports(&self, feature: BlockFeature) -> bool {
        matches!(feature, BlockFeature::Flush | BlockFeature::WriteZeroes)
    }
    fn submit(
        &self,
        req: BlockRequest,
    ) -> impl core::future::Future<Output = BlockCompletion> + Send {
        let kind = match req.op {
            BlockOp::Read => IoKind::Read,
            BlockOp::Write { fua } => IoKind::Write { fua },
            _ => IoKind::Write { fua: false },
        };
        self.log.lock().push(IoRecord {
            kind,
            lba: req.lba,
            blocks: req.blocks,
        });
        let result = self.transfer(&req);
        core::future::ready(BlockCompletion {
            tag: 0,
            user_tag: req.user_tag,
            result,
        })
    }
    async fn flush(&self) {}
    async fn flush_result(&self) -> Result<(), BlockError> {
        self.log.lock().push(IoRecord {
            kind: IoKind::Flush,
            lba: 0,
            blocks: 0,
        });
        Ok(())
    }
    async fn discard(&self, _range: LbaRange) {}
    async fn cancel(&self, _tag: u64) -> CancelResult {
        CancelResult::NotFound
    }
}

/// Geometry of a fixture volume: two FATs, 512-byte sectors.
#[derive(Clone, Copy)]
struct Geometry {
    version: FatVersion,
    sec_per_clus: u8,
    rsvd: u32,
    fat_sz: u32,
    root_ent: u32,
    clusters: u32,
}

impl Geometry {
    fn fat32(clusters: u32, sec_per_clus: u8) -> Self {
        Self {
            version: FatVersion::Fat32,
            sec_per_clus,
            rsvd: 32,
            fat_sz: ((clusters + 2) * 4).div_ceil(LBS as u32),
            root_ent: 0,
            clusters,
        }
    }

    fn fat16(clusters: u32, sec_per_clus: u8) -> Self {
        Self {
            version: FatVersion::Fat16,
            sec_per_clus,
            rsvd: 1,
            fat_sz: ((clusters + 2) * 2).div_ceil(LBS as u32),
            root_ent: 512,
            clusters,
        }
    }

    fn root_sectors(&self) -> u32 {
        (self.root_ent * 32).div_ceil(LBS as u32)
    }

    fn first_data(&self) -> u64 {
        u64::from(self.rsvd + 2 * self.fat_sz + self.root_sectors())
    }

    fn total_sectors(&self) -> u64 {
        self.first_data() + u64::from(self.clusters) * u64::from(self.sec_per_clus)
    }

    fn cluster_bytes(&self) -> usize {
        LBS * self.sec_per_clus as usize
    }

    fn cluster_lba(&self, cluster: u32) -> u64 {
        self.first_data() + u64::from(cluster - 2) * u64::from(self.sec_per_clus)
    }

    fn entry_bytes(&self) -> usize {
        if self.version == FatVersion::Fat32 {
            4
        } else {
            2
        }
    }

    fn eoc(&self) -> u32 {
        if self.version == FatVersion::Fat32 {
            0x0FFF_FFFF
        } else {
            0xFFFF
        }
    }

    fn fat_range(&self, copy: u32) -> core::ops::Range<u64> {
        let start = u64::from(self.rsvd + copy * self.fat_sz);
        start..start + u64::from(self.fat_sz)
    }

    fn is_fat_lba(&self, lba: u64) -> bool {
        self.fat_range(0).contains(&lba) || self.fat_range(1).contains(&lba)
    }

    /// Whether `lba` holds the root directory (the fixtures' only one).
    fn is_dir_lba(&self, lba: u64) -> bool {
        let len = if self.version == FatVersion::Fat32 {
            u64::from(self.sec_per_clus)
        } else {
            u64::from(self.root_sectors())
        };
        (self.root_lba()..self.root_lba() + len).contains(&lba)
    }

    /// The root directory's first sector: cluster 2 on FAT32, the fixed
    /// region after the FATs otherwise.
    fn root_lba(&self) -> u64 {
        if self.version == FatVersion::Fat32 {
            self.cluster_lba(2)
        } else {
            u64::from(self.rsvd + 2 * self.fat_sz)
        }
    }
}

/// A fixture volume under construction: the FAT and the root directory
/// are built in memory, then written to a fresh [`CountingDevice`].
struct Image {
    g: Geometry,
    fat: Vec<u8>,
    root: Vec<u8>,
    files: usize,
    data: Vec<(u64, Vec<u8>)>,
}

impl Image {
    fn new(g: Geometry) -> Self {
        let mut image = Self {
            g,
            fat: vec![0u8; g.fat_sz as usize * LBS],
            root: vec![0u8; LBS],
            files: 0,
            data: Vec::new(),
        };
        image.set(0, 0x0FFF_FFF8);
        image.set(1, g.eoc());
        if g.version == FatVersion::Fat32 {
            image.set(2, g.eoc()); // root directory cluster
        }
        image
    }

    fn set(&mut self, cluster: u32, value: u32) {
        let off = cluster as usize * self.g.entry_bytes();
        if self.g.entry_bytes() == 4 {
            self.fat[off..off + 4].copy_from_slice(&value.to_le_bytes());
        } else {
            self.fat[off..off + 2].copy_from_slice(&(value as u16).to_le_bytes());
        }
    }

    fn is_free(&self, cluster: u32) -> bool {
        let off = cluster as usize * self.g.entry_bytes();
        self.fat[off..off + self.g.entry_bytes()]
            .iter()
            .all(|b| *b == 0)
    }

    /// Link `clusters` as one chain ending in end-of-chain.
    fn chain(&mut self, clusters: &[u32]) {
        for pair in clusters.windows(2) {
            self.set(pair[0], pair[1]);
        }
        if let Some(&last) = clusters.last() {
            self.set(last, self.g.eoc());
        }
    }

    /// Add a root-directory entry `name` (11-byte 8.3 form) of `size` bytes
    /// whose chain starts at `first`, with `content` as its data.
    fn file(&mut self, name: &[u8; 11], chain: &[u32], content: &[u8]) {
        let slot = self.files * 32;
        self.files += 1;
        let first = chain.first().copied().unwrap_or(0);
        let e = &mut self.root[slot..slot + 32];
        e[0..11].copy_from_slice(name);
        e[11] = 0x20;
        e[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
        e[26..28].copy_from_slice(&(first as u16).to_le_bytes());
        e[28..32].copy_from_slice(&(content.len() as u32).to_le_bytes());
        self.chain(chain);
        let per = self.g.cluster_bytes();
        for (i, part) in content.chunks(per).enumerate() {
            self.data
                .push((self.g.cluster_lba(chain[i]), part.to_vec()));
        }
    }

    /// Mark every cluster from `from` on used except each `free_every`-th:
    /// a nearly full volume whose free space is scattered in one-cluster
    /// holes. Returns the number of free clusters left.
    fn fragment(&mut self, from: u32, free_every: u32) -> u32 {
        let end = self.g.clusters + 2;
        for cluster in from..end {
            if cluster % free_every != 0 {
                self.set(cluster, self.g.eoc());
            }
        }
        self.free_count()
    }

    fn free_count(&self) -> u32 {
        (2..self.g.clusters + 2)
            .filter(|&c| self.is_free(c))
            .count() as u32
    }

    /// Write the volume to a fresh device. `fsinfo` is FAT32's
    /// `(free_count, nxt_free)`.
    fn install(&self, fsinfo: Option<(u32, u32)>) -> Arc<CountingDevice> {
        let g = self.g;
        let dev = CountingDevice::new(g.total_sectors());
        let mut bpb = vec![0u8; LBS];
        bpb[0..3].copy_from_slice(&[0xEB, 0x58, 0x90]);
        bpb[3..11].copy_from_slice(b"NARFFAT ");
        bpb[11..13].copy_from_slice(&(LBS as u16).to_le_bytes());
        bpb[13] = g.sec_per_clus;
        bpb[14..16].copy_from_slice(&(g.rsvd as u16).to_le_bytes());
        bpb[16] = 2;
        bpb[17..19].copy_from_slice(&(g.root_ent as u16).to_le_bytes());
        bpb[21] = 0xF8;
        bpb[32..36].copy_from_slice(&(g.total_sectors() as u32).to_le_bytes());
        if g.version == FatVersion::Fat32 {
            bpb[36..40].copy_from_slice(&g.fat_sz.to_le_bytes());
            bpb[44..48].copy_from_slice(&2u32.to_le_bytes()); // root cluster
            bpb[48..50].copy_from_slice(&1u16.to_le_bytes()); // FSInfo sector
        } else {
            bpb[22..24].copy_from_slice(&(g.fat_sz as u16).to_le_bytes());
        }
        bpb[510] = 0x55;
        bpb[511] = 0xAA;
        dev.put(0, &bpb);
        if let Some((free, next)) = fsinfo {
            let mut info = vec![0u8; LBS];
            info[0..4].copy_from_slice(&0x4161_5252u32.to_le_bytes());
            info[484..488].copy_from_slice(&0x6141_7272u32.to_le_bytes());
            info[488..492].copy_from_slice(&free.to_le_bytes());
            info[492..496].copy_from_slice(&next.to_le_bytes());
            info[508..512].copy_from_slice(&0xAA55_0000u32.to_le_bytes());
            dev.put(1, &info);
        }
        for copy in 0..2 {
            dev.put(g.fat_range(copy).start, &self.fat);
        }
        dev.put(g.root_lba(), &self.root);
        for (lba, bytes) in &self.data {
            dev.put(*lba, bytes);
        }
        dev
    }
}

fn mount(dev: &Arc<CountingDevice>) -> Option<TcbArc<FatVolume<CountingDevice>>> {
    drive(FatVolume::mount(dev.clone(), DomainId::DRIVER_0))?.ok()
}

fn lookup(volume: &TcbArc<FatVolume<CountingDevice>>, name: &str) -> Option<TcbArc<dyn FileOps>> {
    drive(volume.root().lookup_async(name))?.ok()
}

/// Byte `i` of a fixture file: varies within and across sectors.
fn pattern(i: usize, seed: u8) -> u8 {
    ((i >> 9) as u8).wrapping_mul(31) ^ (i as u8) ^ seed
}

fn pattern_bytes(len: usize, seed: u8) -> Vec<u8> {
    (0..len).map(|i| pattern(i, seed)).collect()
}

/// What a run of requests did, split the way the bounds are stated.
/// Directory-entry and FSInfo requests count as `other`.
#[derive(Default, Debug)]
struct Counts {
    total: usize,
    data_reads: usize,
    data_writes: usize,
    fat_reads: usize,
    fat_writes: usize,
    other: usize,
    fua: usize,
    flushes: usize,
}

fn classify(g: &Geometry, records: &[IoRecord]) -> Counts {
    let mut c = Counts::default();
    for r in records {
        c.total += 1;
        let data = r.lba >= g.first_data() && !g.is_dir_lba(r.lba);
        match r.kind {
            IoKind::Flush => c.flushes += 1,
            IoKind::Read if g.is_fat_lba(r.lba) => c.fat_reads += 1,
            IoKind::Read if data => c.data_reads += 1,
            IoKind::Write { .. } if g.is_fat_lba(r.lba) => c.fat_writes += 1,
            IoKind::Write { .. } if data => c.data_writes += 1,
            _ => c.other += 1,
        }
        if r.kind == (IoKind::Write { fua: true }) {
            c.fua += 1;
        }
    }
    c
}

fn report(what: &str, c: &Counts) {
    let _ = writeln!(
        narf_console::Writer,
        "  FAT I/O {what}: {} requests (data r/w {}/{}, FAT r/w {}/{}, other {}, FUA {}, flush {})",
        c.total,
        c.data_reads,
        c.data_writes,
        c.fat_reads,
        c.fat_writes,
        c.other,
        c.fua,
        c.flushes
    );
}

/// The 4 KiB-cluster FAT32 geometry of the ESP the slow writes were seen
/// on, at the smallest size that is still FAT32 (65,525 clusters).
fn esp_like() -> Geometry {
    Geometry::fat32(65_600, 8)
}

const MIB: usize = 1 << 20;
/// `sys_write`'s per-`FileOps::write` chunk (`handlers/sys_write.rs`).
const CHUNK: usize = 64 * 1024;

/// A contiguous 1 MiB file, `BIG.BIN`, in clusters 3..=258.
fn one_mib_file() -> (Geometry, Arc<CountingDevice>, Vec<u8>) {
    let g = esp_like();
    let mut image = Image::new(g);
    let content = pattern_bytes(MIB, 0);
    let chain: Vec<u32> = (3..3 + (MIB / g.cluster_bytes()) as u32).collect();
    image.file(b"BIG     BIN", &chain, &content);
    let free = image.free_count();
    let dev = image.install(Some((free, 2)));
    (g, dev, content)
}

/// Sequential 1 MiB read in `sys_write`-sized calls. Linux reads a
/// contiguous file in readahead-window requests and the file's FAT block
/// once; one request per 64 KiB call plus a few FAT reads is that shape.
fn smoke_fat_io_sequential_read_requests() -> TestResult {
    let (g, dev, content) = one_mib_file();
    let Some(volume) = mount(&dev) else {
        return TestResult::Fail("mount failed");
    };
    let Some(file) = lookup(&volume, "BIG.BIN") else {
        return TestResult::Fail("lookup BIG.BIN failed");
    };
    let mark = dev.mark();
    let mut back = vec![0u8; MIB];
    for (i, chunk) in back.chunks_mut(CHUNK).enumerate() {
        if !matches!(drive(file.read((i * CHUNK) as u64, chunk)), Some(Ok(n)) if n == CHUNK) {
            return TestResult::Fail("sequential read failed");
        }
    }
    let c = classify(&g, &dev.since(mark));
    report("1 MiB sequential read", &c);
    if back != content {
        return TestResult::Fail("sequential read returned wrong bytes");
    }
    let calls = MIB / CHUNK;
    if c.data_reads > calls || c.fat_reads > 2 || c.total > calls + 2 {
        return TestResult::Fail("sequential read is not one request per contiguous run");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat/io", smoke_fat_io_sequential_read_requests);

/// Overwrite of the same 1 MiB file: no allocation, so no FAT write, and
/// no FUA (Linux writes data through the page cache; durability is
/// fsync's job).
fn smoke_fat_io_overwrite_requests() -> TestResult {
    let (g, dev, _) = one_mib_file();
    let Some(volume) = mount(&dev) else {
        return TestResult::Fail("mount failed");
    };
    let Some(file) = lookup(&volume, "BIG.BIN") else {
        return TestResult::Fail("lookup BIG.BIN failed");
    };
    let fresh = pattern_bytes(MIB, 0x5A);
    let mark = dev.mark();
    for (i, chunk) in fresh.chunks(CHUNK).enumerate() {
        if !matches!(drive(file.write((i * CHUNK) as u64, chunk)), Some(Ok(n)) if n == CHUNK) {
            return TestResult::Fail("overwrite failed");
        }
    }
    let c = classify(&g, &dev.since(mark));
    report("1 MiB overwrite", &c);
    let calls = MIB / CHUNK;
    if c.fua != 0 {
        return TestResult::Fail("overwrite used FUA for ordinary data writes");
    }
    if c.data_writes > calls || c.fat_writes != 0 || c.total > calls + 2 {
        return TestResult::Fail("overwrite is not one request per contiguous run");
    }
    for cluster in 0..MIB / g.cluster_bytes() {
        let lba = g.cluster_lba(3 + cluster as u32);
        for s in 0..g.sec_per_clus as usize {
            let at = (cluster * g.sec_per_clus as usize + s) * LBS;
            if dev.sector(lba + s as u64) != fresh[at..at + LBS] {
                return TestResult::Fail("overwrite left the wrong bytes on the device");
            }
        }
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat/io", smoke_fat_io_overwrite_requests);

/// Append `clusters` clusters to a new file on a nearly full volume whose
/// free space is one-cluster holes (every fourth cluster), in calls of
/// `per_call` clusters. Returns the requests, the write calls and the data
/// read back through a fresh lookup.
fn fragmented_append(
    g: Geometry,
    fsinfo: bool,
    clusters: usize,
    per_call: usize,
) -> Result<(Counts, usize), &'static str> {
    let mut image = Image::new(g);
    let free = image.fragment(3, 4);
    let dev = image.install(fsinfo.then_some((free, 2)));
    let volume = mount(&dev).ok_or("mount failed")?;
    let file = drive(volume.root().create("APPEND.BIN"))
        .and_then(|r| r.ok())
        .ok_or("create failed")?;
    let bytes = pattern_bytes(clusters * g.cluster_bytes(), 0x33);
    let call = per_call * g.cluster_bytes();
    let mark = dev.mark();
    for (i, chunk) in bytes.chunks(call).enumerate() {
        if !matches!(drive(file.write((i * call) as u64, chunk)), Some(Ok(n)) if n == chunk.len()) {
            return Err("append write failed");
        }
    }
    let counts = classify(&g, &dev.since(mark));
    let again = lookup(&volume, "APPEND.BIN").ok_or("lookup after append failed")?;
    let mut back = vec![0u8; bytes.len()];
    if !matches!(drive(again.read(0, &mut back)), Some(Ok(n)) if n == bytes.len()) || back != bytes
    {
        return Err("appended bytes did not read back");
    }
    Ok((counts, bytes.len().div_ceil(call)))
}

fn check_fragmented_append(what: &str, g: Geometry, fsinfo: bool, per_call: usize) -> TestResult {
    let small_n = 64;
    let (small, large) = match (
        fragmented_append(g, fsinfo, small_n, per_call),
        fragmented_append(g, fsinfo, 2 * small_n, per_call),
    ) {
        (Ok(small), Ok(large)) => (small, large),
        (Err(e), _) | (_, Err(e)) => return TestResult::Fail(e),
    };
    report(&alloc::format!("{what}, {small_n} clusters"), &small.0);
    report(
        &alloc::format!("{what}, {} clusters", 2 * small_n),
        &large.0,
    );
    // One data write per (here never contiguous) cluster, and per write
    // call a bounded number of FAT block reads and write-backs (both
    // copies) plus the directory entry: what Linux's buffer cache does.
    for (n, (c, calls)) in [(small_n, &small), (2 * small_n, &large)] {
        if c.data_writes > n || c.total > n + 8 * calls + 8 {
            return TestResult::Fail(
                "append on a fragmented volume costs more than O(1) per cluster",
            );
        }
    }
    if large.0.total > 2 * small.0.total + 8 {
        return TestResult::Fail("append on a fragmented volume grows superlinearly");
    }
    TestResult::Pass
}

/// FAT32 with a valid FSInfo whose hint is mkfs.fat's 2.
fn smoke_fat_io_fragmented_append_fat32() -> TestResult {
    check_fragmented_append("fragmented FAT32 append", esp_like(), true, 16)
}
kernel_test_in!("drivers/fs/fat/io", smoke_fat_io_fragmented_append_fat32);

/// FAT16 has no FSInfo: Linux keeps `sbi->prev_free` in memory for every
/// FAT width (`fat_fill_super` starts it at `FAT_START_ENT`).
fn smoke_fat_io_fragmented_append_fat16() -> TestResult {
    check_fragmented_append(
        "fragmented FAT16 append",
        Geometry::fat16(4_400, 1),
        false,
        4,
    )
}
kernel_test_in!("drivers/fs/fat/io", smoke_fat_io_fragmented_append_fat16);

/// FSInfo's next-free field holds 0xFFFFFFFF ("unknown", FATGEN §5).
/// `fat_fill_super` reduces it modulo `max_cluster` and restarts below
/// `FAT_START_ENT`; it must never address a FAT entry past the volume.
fn smoke_fat_io_unknown_next_free_hint() -> TestResult {
    let g = esp_like();
    let image = Image::new(g);
    let dev = image.install(Some((0xFFFF_FFFF, 0xFFFF_FFFF)));
    let Some(volume) = mount(&dev) else {
        return TestResult::Fail("mount failed");
    };
    let Some(Ok(file)) = drive(volume.root().create("HINT.BIN")) else {
        return TestResult::Fail("create failed");
    };
    let bytes = pattern_bytes(2 * g.cluster_bytes(), 0x11);
    let mark = dev.mark();
    let wrote = drive(file.write(0, &bytes));
    let records = dev.since(mark);
    let c = classify(&g, &records);
    report("unknown next-free hint", &c);
    if records
        .iter()
        .any(|r| r.lba + u64::from(r.blocks) > g.total_sectors())
    {
        return TestResult::Fail("allocation addressed a sector past the volume");
    }
    if !matches!(wrote, Some(Ok(n)) if n == bytes.len()) {
        return TestResult::Fail("write with an unknown next-free hint failed");
    }
    let root = dev.sector(g.root_lba());
    let first = u32::from(u16::from_le_bytes([root[26], root[27]]))
        | u32::from(u16::from_le_bytes([root[20], root[21]])) << 16;
    if !(2..g.clusters + 2).contains(&first) {
        return TestResult::Fail("allocated a cluster outside the volume");
    }
    if c.fat_reads > 2 {
        return TestResult::Fail("allocation scanned more FAT than one free entry needs");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat/io", smoke_fat_io_unknown_next_free_hint);

fn fat_entry(dev: &CountingDevice, g: &Geometry, copy: u32, cluster: u32) -> u32 {
    let off = cluster as usize * g.entry_bytes();
    let sector = dev.sector(g.fat_range(copy).start + (off / LBS) as u64);
    let at = off % LBS;
    if g.entry_bytes() == 4 {
        u32::from_le_bytes([sector[at], sector[at + 1], sector[at + 2], sector[at + 3]])
            & 0x0FFF_FFFF
    } else {
        u32::from(u16::from_le_bytes([sector[at], sector[at + 1]]))
    }
}

fn fat_copies_match(dev: &CountingDevice, g: &Geometry) -> bool {
    g.fat_range(0)
        .zip(g.fat_range(1))
        .all(|(a, b)| dev.sector(a) == dev.sector(b))
}

fn fsinfo(dev: &CountingDevice) -> (u32, u32) {
    let s = dev.sector(1);
    (
        u32::from_le_bytes([s[488], s[489], s[490], s[491]]),
        u32::from_le_bytes([s[492], s[493], s[494], s[495]]),
    )
}

/// The chain on the device's primary FAT from `first`, at most `limit`.
fn device_chain(dev: &CountingDevice, g: &Geometry, first: u32, limit: usize) -> Vec<u32> {
    let mut chain = vec![first];
    while chain.len() <= limit {
        let next = fat_entry(dev, g, 0, *chain.last().unwrap());
        if !(2..0x0FFF_FFF8).contains(&next) {
            break;
        }
        chain.push(next);
    }
    chain
}

/// Every write issued since `mark` is followed by a device flush.
fn flushed_after_writes(records: &[IoRecord]) -> bool {
    let last_write = records
        .iter()
        .rposition(|r| matches!(r.kind, IoKind::Write { .. }));
    let last_flush = records.iter().rposition(|r| r.kind == IoKind::Flush);
    match (last_write, last_flush) {
        (Some(w), Some(f)) => f > w,
        (None, Some(_)) => true,
        _ => false,
    }
}

/// After fsync the data, the chain in BOTH FAT copies, the directory
/// entry and FSInfo are on the device, and a device flush followed the
/// last write (`fat_file_fsync`: sync the file's and the FAT's buffers,
/// then `blkdev_issue_flush`). A fresh mount reads the file back. Shrink
/// and unlink then return their clusters in both copies and in FSInfo
/// (`fat_free_clusters`, `fat_clusters_flush`).
fn smoke_fat_io_fsync_durability() -> TestResult {
    let g = esp_like();
    let image = Image::new(g);
    let free0 = image.free_count();
    let dev = image.install(Some((free0, 2)));
    let Some(volume) = mount(&dev) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let Some(Ok(file)) = drive(root.create("DUR.BIN")) else {
        return TestResult::Fail("create failed");
    };
    let clusters = 16usize;
    let bytes = pattern_bytes(clusters * g.cluster_bytes(), 0x77);
    let mark = dev.mark();
    if !matches!(drive(file.write(0, &bytes)), Some(Ok(n)) if n == bytes.len()) {
        return TestResult::Fail("write failed");
    }
    if !matches!(drive(file.fsync(false)), Some(Ok(()))) {
        return TestResult::Fail("fsync failed");
    }
    let records = dev.since(mark);
    report("64 KiB write + fsync", &classify(&g, &records));
    if !flushed_after_writes(&records) {
        return TestResult::Fail("fsync did not flush the device after the last write");
    }
    let dir = dev.sector(g.root_lba());
    let first = u32::from(u16::from_le_bytes([dir[26], dir[27]]))
        | u32::from(u16::from_le_bytes([dir[20], dir[21]])) << 16;
    let size = u32::from_le_bytes([dir[28], dir[29], dir[30], dir[31]]);
    if size as usize != bytes.len() || first < 3 {
        return TestResult::Fail("directory entry not on the device after fsync");
    }
    let chain = device_chain(&dev, &g, first, clusters + 1);
    if chain.len() != clusters || fat_entry(&dev, &g, 0, *chain.last().unwrap()) < 0x0FFF_FFF8 {
        return TestResult::Fail("cluster chain not on the device after fsync");
    }
    if !fat_copies_match(&dev, &g) {
        return TestResult::Fail("FAT copies differ after fsync");
    }
    for (i, &cluster) in chain.iter().enumerate() {
        let lba = g.cluster_lba(cluster);
        for s in 0..g.sec_per_clus as usize {
            let at = (i * g.sec_per_clus as usize + s) * LBS;
            if dev.sector(lba + s as u64) != bytes[at..at + LBS] {
                return TestResult::Fail("data not on the device after fsync");
            }
        }
    }
    // `fat_clusters_flush`: free count and `prev_free`, the last cluster
    // handed out.
    if fsinfo(&dev) != (free0 - clusters as u32, *chain.last().unwrap()) {
        return TestResult::Fail("FSInfo not updated on the device after fsync");
    }
    let Some(remount) = mount(&dev) else {
        return TestResult::Fail("remount failed");
    };
    let Some(again) = lookup(&remount, "DUR.BIN") else {
        return TestResult::Fail("lookup on remount failed");
    };
    let mut back = vec![0u8; bytes.len()];
    if !matches!(drive(again.read(0, &mut back)), Some(Ok(n)) if n == bytes.len()) || back != bytes
    {
        return TestResult::Fail("remount read back different bytes");
    }
    drop(again);
    drop(remount);

    // Shrink to two clusters, then unlink.
    let mark = dev.mark();
    if !matches!(
        drive(file.truncate(2 * g.cluster_bytes() as u64)),
        Some(Ok(()))
    ) || !matches!(drive(file.fsync(false)), Some(Ok(())))
    {
        return TestResult::Fail("truncate + fsync failed");
    }
    if !flushed_after_writes(&dev.since(mark)) {
        return TestResult::Fail("fsync after truncate did not flush the device");
    }
    if device_chain(&dev, &g, first, clusters + 1).len() != 2
        || chain[2..].iter().any(|&c| fat_entry(&dev, &g, 0, c) != 0)
        || !fat_copies_match(&dev, &g)
        || fsinfo(&dev).0 != free0 - 2
    {
        return TestResult::Fail("truncate did not free the tail in both FATs and FSInfo");
    }
    drop(file);
    if !matches!(drive(root.unlink("DUR.BIN")), Some(Ok(())))
        || !matches!(drive(root.fsync(false)), Some(Ok(())))
    {
        return TestResult::Fail("unlink + fsync failed");
    }
    if chain.iter().any(|&c| fat_entry(&dev, &g, 0, c) != 0)
        || !fat_copies_match(&dev, &g)
        || fsinfo(&dev).0 != free0
    {
        return TestResult::Fail("unlink did not free the chain in both FATs and FSInfo");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat/io", smoke_fat_io_fsync_durability);

/// Root-directory entry `slot`'s `(first cluster, size)` on the device.
fn dir_entry(dev: &CountingDevice, g: &Geometry, slot: usize) -> (u32, u32) {
    let dir = dev.sector(g.root_lba());
    let e = &dir[slot * 32..slot * 32 + 32];
    let first = u32::from(u16::from_le_bytes([e[26], e[27]]))
        | u32::from(u16::from_le_bytes([e[20], e[21]])) << 16;
    (first, u32::from_le_bytes([e[28], e[29], e[30], e[31]]))
}

/// A write or grow that runs out of space before any byte lands frees
/// every cluster it allocated, the empty file's head included: Linux
/// `fat_write_failed` → `fat_truncate_blocks(inode, i_size)`. The head is
/// stamped into the entry only once a write succeeds, so a head kept
/// after a failure would be in no chain the volume can reach.
fn smoke_fat_io_failed_write_frees_clusters() -> TestResult {
    let g = esp_like();
    let n = 8u32;
    let mut image = Image::new(g);
    // Clusters 3..3+n free, everything after in use.
    let free0 = image.fragment(3 + n, u32::MAX);
    if free0 != n {
        return TestResult::Fail("fixture does not leave n free clusters");
    }
    let dev = image.install(Some((free0, 2)));
    let Some(volume) = mount(&dev) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let bpc = g.cluster_bytes();
    let all_free = |dev: &CountingDevice| (3..3 + n).all(|c| fat_entry(dev, &g, 0, c) == 0);

    // Write one cluster past a hole of n clusters: the head plus the hole
    // need n + 1 clusters.
    let Some(Ok(hole)) = drive(root.create("HOLE.BIN")) else {
        return TestResult::Fail("create HOLE.BIN failed");
    };
    let bytes = pattern_bytes(bpc, 0x5A);
    if !matches!(
        drive(hole.write(u64::from(n) * bpc as u64, &bytes)),
        Some(Err(narf_filesystem::FsError::NoSpace))
    ) {
        return TestResult::Fail("write past the free space did not fail with ENOSPC");
    }
    if hole.stat().size != 0 || !matches!(drive(hole.fsync(false)), Some(Ok(()))) {
        return TestResult::Fail("failed write changed the size, or fsync failed");
    }
    if !all_free(&dev) || fsinfo(&dev).0 != free0 || dir_entry(&dev, &g, 0) != (0, 0) {
        return TestResult::Fail("failed write leaked the clusters it allocated");
    }

    // Grow an empty file past the free space.
    let Some(Ok(grow)) = drive(root.create("GROW.BIN")) else {
        return TestResult::Fail("create GROW.BIN failed");
    };
    if !matches!(
        drive(grow.truncate(u64::from(n + 1) * bpc as u64)),
        Some(Err(narf_filesystem::FsError::NoSpace))
    ) {
        return TestResult::Fail("grow past the free space did not fail with ENOSPC");
    }
    if grow.stat().size != 0 || !matches!(drive(grow.fsync(false)), Some(Ok(()))) {
        return TestResult::Fail("failed grow changed the size, or fsync failed");
    }
    if !all_free(&dev) || fsinfo(&dev).0 != free0 || dir_entry(&dev, &g, 1) != (0, 0) {
        return TestResult::Fail("failed grow leaked the clusters it allocated");
    }

    // Every cluster is still there to use.
    let fill = pattern_bytes(n as usize * bpc, 0x6B);
    if !matches!(drive(hole.write(0, &fill)), Some(Ok(w)) if w == fill.len()) {
        return TestResult::Fail("the freed clusters could not be written");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat/io",
    smoke_fat_io_failed_write_frees_clusters
);

/// A device error partway through a write: the bytes that landed are
/// reported and kept (`generic_perform_write` returns them), and the
/// clusters linked past them are freed (`fat_write_failed`). The file
/// then continues where the short write stopped.
fn smoke_fat_io_failed_write_short_count() -> TestResult {
    let g = esp_like();
    let mut image = Image::new(g);
    // One-cluster holes, so every cluster of the write is its own request.
    let free0 = image.fragment(3, 4);
    let holes: Vec<u32> = (3..g.clusters + 2)
        .filter(|&c| image.is_free(c))
        .take(4)
        .collect();
    let dev = image.install(Some((free0, 2)));
    let Some(volume) = mount(&dev) else {
        return TestResult::Fail("mount failed");
    };
    let Some(Ok(file)) = drive(volume.root().create("SHORT.BIN")) else {
        return TestResult::Fail("create failed");
    };
    let bpc = g.cluster_bytes();
    let bytes = pattern_bytes(4 * bpc, 0x2C);
    dev.fail_writes_at(g.cluster_lba(holes[2]));
    if !matches!(drive(file.write(0, &bytes)), Some(Ok(w)) if w == 2 * bpc) {
        return TestResult::Fail("write failing at its third cluster did not return two");
    }
    dev.fail_writes_at(u64::MAX);
    if file.stat().size != 2 * bpc as u64 || !matches!(drive(file.fsync(false)), Some(Ok(()))) {
        return TestResult::Fail("short write did not publish the landed bytes, or fsync failed");
    }
    if dir_entry(&dev, &g, 0) != (holes[0], 2 * bpc as u32)
        || device_chain(&dev, &g, holes[0], 4) != holes[..2]
        || holes[2..].iter().any(|&c| fat_entry(&dev, &g, 0, c) != 0)
        || !fat_copies_match(&dev, &g)
        || fsinfo(&dev).0 != free0 - 2
    {
        return TestResult::Fail("short write kept clusters past the landed bytes");
    }
    if !matches!(drive(file.write(2 * bpc as u64, &bytes[2 * bpc..])), Some(Ok(w)) if w == 2 * bpc)
    {
        return TestResult::Fail("write after the short write failed");
    }
    let mut back = vec![0u8; bytes.len()];
    if !matches!(drive(file.read(0, &mut back)), Some(Ok(r)) if r == bytes.len()) || back != bytes {
        return TestResult::Fail("file did not read back after the short write");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat/io", smoke_fat_io_failed_write_short_count);

/// `umount` writes out what the volume keeps for its `sync_fs`: Linux
/// `cleanup_mnt` → `deactivate_super` → `generic_shutdown_super` →
/// `sync_filesystem` → `fat_sync_fs` → `fat_clusters_flush`. A write's
/// clusters reach the FAT when the write ends, but FSInfo's free count and
/// next-free hint only on a sync; the unmount of the volume's last mount is
/// one, so the device holds the new FSInfo once `unmount` returns.
fn smoke_fat_io_umount_writes_fsinfo() -> TestResult {
    let g = esp_like();
    let image = Image::new(g);
    let free0 = image.free_count();
    let dev = image.install(Some((free0, 2)));
    let Some(volume) = mount(&dev) else {
        return TestResult::Fail("mount failed");
    };
    let at = "/__narf_fat_umount_fsinfo";
    let registry = narf_filesystem::registry();
    let Ok(handle) = registry.mount_arc(
        &narf_filesystem::bootstrap_mount_authority(),
        at,
        volume.clone(),
    ) else {
        return TestResult::Fail("attaching the volume failed");
    };
    let clusters = 4usize;
    let bytes = pattern_bytes(clusters * g.cluster_bytes(), 0x5A);
    let written = match drive(volume.root().create("UMOUNT.BIN")) {
        Some(Ok(file)) => matches!(drive(file.write(0, &bytes)), Some(Ok(n)) if n == bytes.len()),
        _ => false,
    };
    let before = fsinfo(&dev);
    // The write cleared FAT[1]'s clean-shutdown bit on disk
    // (#3687): a hard poweroff here leaves a dirty volume.
    let dirty_state = fat_entry(&dev, &g, 0, 1);
    let unmounted = registry.unmount(&handle, at).is_ok();
    let after = fsinfo(&dev);
    // The unmount sync set it again, on both FAT copies.
    let clean_state = fat_entry(&dev, &g, 0, 1);
    let clean_mirror = fat_entry(&dev, &g, 1, 1);
    if dirty_state & (1 << 27) != 0 {
        return TestResult::Fail("write did not clear the FAT clean-shutdown bit");
    }
    if clean_state & (1 << 27) == 0 || clean_mirror & (1 << 27) == 0 {
        return TestResult::Fail("unmount sync did not set the FAT clean-shutdown bit");
    }
    if !written || !unmounted {
        return TestResult::Fail("create, write or unmount failed");
    }
    if before != (free0, 2) {
        return TestResult::Fail("fixture: FSInfo was written before any sync");
    }
    let (first, _) = dir_entry(&dev, &g, 0);
    let chain = device_chain(&dev, &g, first, clusters + 1);
    if chain.len() != clusters {
        return TestResult::Fail("the file's cluster chain is not on the device");
    }
    if after != (free0 - clusters as u32, chain[clusters - 1]) {
        return TestResult::Fail("umount returned without writing FSInfo (no sync_filesystem)");
    }
    TestResult::Pass
}
kernel_test_in!("drivers/fs/fat/io", smoke_fat_io_umount_writes_fsinfo);

/// A volume is not shut down cleanly while a file that was removed is open: no
/// entry has its clusters. The sync after they are free makes it clean.
fn smoke_fat_io_removed_open_file_is_not_clean() -> TestResult {
    let g = esp_like();
    let image = Image::new(g);
    let free0 = image.free_count();
    let dev = image.install(Some((free0, 2)));
    let Some(volume) = mount(&dev) else {
        return TestResult::Fail("mount failed");
    };
    let root = volume.root();
    let bytes = pattern_bytes(4 * g.cluster_bytes(), 0x5A);
    let Some(Ok(file)) = drive(root.create("A.BIN")) else {
        return TestResult::Fail("create failed");
    };
    if !matches!(drive(file.write(0, &bytes)), Some(Ok(n)) if n == bytes.len()) {
        return TestResult::Fail("write failed");
    }
    let (first, _) = dir_entry(&dev, &g, 0);
    let clean = || fat_entry(&dev, &g, 0, 1) & (1 << 27) != 0;
    let fsync = || {
        matches!(
            drive(narf_filesystem::DirOps::fsync(&*root, false)),
            Some(Ok(()))
        )
    };
    if !fsync() || !clean() {
        return TestResult::Fail("a sync did not make the volume clean (test premise)");
    }
    if !matches!(drive(root.unlink("A.BIN")), Some(Ok(()))) || !fsync() {
        return TestResult::Fail("unlink or sync failed");
    }
    if device_chain(&dev, &g, first, 5).len() != 4 || clean() {
        return TestResult::Fail("a sync hid clusters that no file has");
    }
    drop(file);
    let mut statfs = volume.statfs();
    if !(0..1000).any(|_| drive(statfs.as_mut()).is_some())
        || device_chain(&dev, &g, first, 5).len() == 4
        || clean()
    {
        return TestResult::Fail("statfs freed nothing, or on a clean volume");
    }
    if !fsync() || device_chain(&dev, &g, first, 5).len() == 4 || !clean() {
        return TestResult::Fail("the last close did not let the volume be clean");
    }
    TestResult::Pass
}
kernel_test_in!(
    "drivers/fs/fat/io",
    smoke_fat_io_removed_open_file_is_not_clean
);
