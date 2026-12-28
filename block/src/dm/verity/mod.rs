// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux source: drivers/md/dm-verity-target.c, v6.8.
// Linux kernel credits: see LICENSES.md.

//! The `verity` target: a read-only device whose every block is checked
//! against a hash tree before it is returned (`veritysetup`,
//! `systemd-veritysetup`, verified `/usr` images).
//!
//! The tree's leaves are the salted digests of the data blocks; each level
//! above holds the digests of the hash blocks below it, and the table line
//! carries the digest of the topmost block. A hash block is checked on the
//! way down from there once and then kept in a cache, so an ordinary read
//! costs one digest per data block. Corrupt blocks are repaired from
//! Reed-Solomon parity when the table names some ([`fec`]).

use crate::tcb_map::TcbMap;
use narf_lib::tcb_arena::TcbArc;
use alloc::boxed::Box;
use alloc::collections::TryReserveError;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt::Write as _;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use narf_crypto::api::{self, HashTfm};
use narf_lib::sync::IrqSafeSpinLock;

use super::{
    parse_sector, split_args, Limits, Span, StatusType, TableDevice, TableEvent, Target,
    TargetContext, SECTOR,
};
use crate::dm_crypt::{errno, CtrError};
use crate::registry::{BlockDeviceSync, BlockIoError};

mod fec;
mod reed_solomon;
mod tests;

/// `DM_VERITY_MAX_LEVELS`.
const MAX_LEVELS: usize = 63;
/// `DM_VERITY_MAX_CORRUPTED_ERRS`: errors that are logged and announced.
const MAX_REPORTED: u32 = 100;
/// `DM_VERITY_ENV_VAR_NAME`: the uevent variable naming a corrupt block.
const ERR_BLOCK: &str = "DM_VERITY_ERR_BLOCK_NR";
/// Largest data block (a page, as on Linux) and hash block. LINUX-GAP: Linux
/// takes any power of two for a hash block; tools stop at 512 KiB.
const MAX_DATA_BLOCK: u32 = 4096;
const MAX_HASH_BLOCK: u32 = 1 << 20;
/// Verified hash blocks kept, in bytes.
const CACHE_BYTES: usize = 2 << 20;

/// What a corrupt block does (`enum verity_mode`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    /// Fail the read.
    Eio,
    /// `ignore_corruption`: log it and return the data.
    Logging,
    /// `restart_on_corruption`.
    Restart,
    /// `panic_on_corruption`.
    Panic,
}

impl Mode {
    fn option(self) -> Option<&'static str> {
        match self {
            Self::Eio => None,
            Self::Logging => Some("ignore_corruption"),
            Self::Restart => Some("restart_on_corruption"),
            Self::Panic => Some("panic_on_corruption"),
        }
    }
}

/// `kernel_restart`, installed by the layer that can restart the machine.
static RESTART: IrqSafeSpinLock<Option<fn() -> !>> = IrqSafeSpinLock::new(None);

/// Install what `restart_on_corruption` calls. Without it that mode panics.
pub fn install_restart(restart: fn() -> !) {
    *RESTART.lock() = Some(restart);
}

/// What a block of the tree or the data covers (`enum verity_block_type`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BlockType {
    Data = 0,
    Metadata = 1,
}

/// The parameters of a tree, as the table line gives them.
struct Tree {
    /// 1, or 0 for the original Chromium OS format: salt after the data, and
    /// digests packed without padding.
    version: u8,
    data: TcbArc<TableDevice>,
    hash: TcbArc<TableDevice>,
    /// log2 of the data block size.
    data_bits: u32,
    /// log2 of the hash block size.
    hash_bits: u32,
    data_blocks: u64,
    /// First block of the tree on the hash device.
    hash_start: u64,
    alg_name: String,
    tfm: HashTfm,
    root: Vec<u8>,
    salt: Vec<u8>,
    /// log2 of the digests in a hash block.
    per_block_bits: u32,
    /// First block of each level, the lowest level first.
    levels: Vec<u64>,
    /// The block after the tree.
    hash_end: u64,
}

/// Room for `bytes`. A block can be large, and a read that finds no memory
/// for it fails.
fn buffer(bytes: usize) -> Result<Vec<u8>, BlockIoError> {
    let mut out = Vec::new();
    out.try_reserve_exact(bytes)
        .map_err(|_| BlockIoError::DriverError)?;
    Ok(out)
}

impl Tree {
    /// `verity_hash`.
    fn digest(&self, data: &[u8]) -> Result<Vec<u8>, BlockIoError> {
        let mut message = buffer(data.len() + self.salt.len())?;
        if self.version >= 1 {
            message.extend_from_slice(&self.salt);
        }
        message.extend_from_slice(data);
        if self.version == 0 {
            message.extend_from_slice(&self.salt);
        }
        api::run_sync(self.tfm.digest(message)).map_err(|_| BlockIoError::DriverError)
    }

    /// `verity_hash_at_level`: the hash block holding the digest of `block`
    /// at `level`, and the digest's place in it.
    fn position(&self, block: u64, level: usize) -> (u64, usize) {
        let position = block >> (level as u32 * self.per_block_bits);
        let index = (position & ((1 << self.per_block_bits) - 1)) as usize;
        let offset = if self.version == 0 {
            index * self.root.len()
        } else {
            index << (self.hash_bits - self.per_block_bits)
        };
        (
            self.levels[level] + (position >> self.per_block_bits),
            offset,
        )
    }

    fn read_block(device: &TableDevice, bits: u32, block: u64) -> Result<Vec<u8>, BlockIoError> {
        let mut out = buffer(1 << bits)?;
        out.resize(1 << bits, 0);
        device.read_sectors(block << (bits - 9), &mut out)?;
        Ok(out)
    }

    fn read_data(&self, block: u64) -> Result<Vec<u8>, BlockIoError> {
        Self::read_block(&self.data, self.data_bits, block)
    }

    fn read_hash(&self, block: u64) -> Result<Vec<u8>, BlockIoError> {
        Self::read_block(&self.hash, self.hash_bits, block)
    }
}

/// Verified hash blocks, the least recently used going first.
struct Cache {
    /// By block number, with the time of the last use.
    blocks: TcbMap<u64, (u64, Arc<Vec<u8>>)>,
    /// Block numbers by time of last use.
    order: TcbMap<u64, u64>,
    clock: u64,
    max: usize,
}

impl Cache {
    fn get(&mut self, block: u64) -> Option<Arc<Vec<u8>>> {
        let (used, data) = self.blocks.get_mut(&block)?;
        self.clock += 1;
        self.order.remove(&*used);
        self.order.insert(self.clock, block);
        *used = self.clock;
        Some(data.clone())
    }

    fn insert(&mut self, block: u64, data: Arc<Vec<u8>>) {
        if self.blocks.len() >= self.max && !self.blocks.contains_key(&block) {
            if let Some((_, oldest)) = self.order.pop_first() {
                self.blocks.remove(&oldest);
            }
        }
        self.clock += 1;
        if let Some((used, _)) = self.blocks.insert(block, (self.clock, data)) {
            self.order.remove(&used);
        }
        self.order.insert(self.clock, block);
    }
}

/// `validated_blocks`: a bit for each data block, in pieces that a large
/// device's bits can be allocated in.
struct Bitset(Vec<Vec<AtomicU64>>);

impl Bitset {
    /// Words in a piece, which fill a page.
    const PIECE: usize = 512;

    fn new(bits: u64) -> Result<Self, TryReserveError> {
        let count = usize::try_from(bits.div_ceil(64 * Self::PIECE as u64)).unwrap_or(usize::MAX);
        let mut pieces = Vec::new();
        pieces.try_reserve_exact(count)?;
        for _ in 0..count {
            let mut piece = Vec::new();
            piece.try_reserve_exact(Self::PIECE)?;
            piece.resize_with(Self::PIECE, || AtomicU64::new(0));
            pieces.push(piece);
        }
        Ok(Self(pieces))
    }

    /// The word and mask of `bit`.
    fn at(&self, bit: u64) -> Option<(&AtomicU64, u64)> {
        let word = usize::try_from(bit / 64).ok()?;
        let piece = self.0.get(word / Self::PIECE)?;
        Some((piece.get(word % Self::PIECE)?, 1 << (bit % 64)))
    }
}

struct Verity {
    tree: Tree,
    len: u64,
    mode: Mode,
    /// `ignore_zero_blocks`: the digest of a block of zeroes.
    zero_digest: Option<Vec<u8>>,
    /// `check_at_most_once`: the data blocks already verified.
    validated: Option<Bitset>,
    /// `try_verify_in_tasklet`: accepted and reported; reads verify where
    /// they are issued in any case.
    tasklet: bool,
    fec: Option<fec::Fec>,
    cache: IrqSafeSpinLock<Cache>,
    /// Some block failed its check, for the status line.
    failed: AtomicBool,
    reported: AtomicU32,
    event: Arc<TableEvent>,
}

/// Rebuilds block `index` of data and tree together so that its digest is
/// the one given. A lookup without one is made for a repair: it must neither
/// start another nor report what the repair is about to fix.
type Repair<'a> = &'a dyn Fn(u64, &[u8]) -> Option<Vec<u8>>;

impl Verity {
    /// `verity_handle_err`: `Ok` when the read goes on with the data as it
    /// is.
    fn corrupted(&self, kind: BlockType, block: u64) -> Result<(), BlockIoError> {
        self.failed.store(true, Ordering::Relaxed);
        let count = self
            .reported
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| {
                (n < MAX_REPORTED).then_some(n + 1)
            });
        if let Ok(before) = count {
            let device = self.tree.data.text();
            let what = match kind {
                BlockType::Data => "data",
                BlockType::Metadata => "metadata",
            };
            log(&format!("{device}: {what} block {block} is corrupted"));
            if before + 1 == MAX_REPORTED {
                log(&format!("{device}: reached maximum errors"));
            }
            self.event
                .uevent(ERR_BLOCK, &format!("{},{block}", kind as u8));
        }
        match self.mode {
            Mode::Eio => Err(BlockIoError::DriverError),
            Mode::Logging => Ok(()),
            Mode::Restart => {
                let restart = *RESTART.lock();
                if let Some(restart) = restart {
                    log("dm-verity device corrupted");
                    restart()
                }
                panic!("dm-verity device corrupted")
            }
            Mode::Panic => panic!("dm-verity device corrupted"),
        }
    }

    /// The hash block `block`, whose digest must be `want`
    /// (`verity_verify_level`).
    fn hash_block(
        &self,
        block: u64,
        want: &[u8],
        repair: Option<Repair<'_>>,
    ) -> Result<Arc<Vec<u8>>, BlockIoError> {
        if let Some(data) = self.cache.lock().get(block) {
            return Ok(data);
        }
        let mut data = self.tree.read_hash(block)?;
        if self.tree.digest(&data)? != want {
            let repair = repair.ok_or(BlockIoError::DriverError)?;
            let index = block - self.tree.hash_start + self.tree.data_blocks;
            match repair(index, want) {
                Some(fixed) => data = fixed,
                None => {
                    self.corrupted(BlockType::Metadata, block)?;
                    // Used this once; it is not to pass for verified.
                    return Ok(Arc::new(data));
                }
            }
        }
        let data = Arc::new(data);
        self.cache.lock().insert(block, data.clone());
        Ok(data)
    }

    /// `verity_hash_for_block`: the digest data block `block` must have.
    fn expected(&self, block: u64, repair: Option<Repair<'_>>) -> Result<Vec<u8>, BlockIoError> {
        let tree = &self.tree;
        let size = tree.root.len();
        // A cached lowest block is verified: no need to walk down to it.
        if !tree.levels.is_empty() {
            let (hash_block, offset) = tree.position(block, 0);
            if let Some(data) = self.cache.lock().get(hash_block) {
                return Ok(data[offset..offset + size].to_vec());
            }
        }
        let mut want = tree.root.clone();
        for level in (0..tree.levels.len()).rev() {
            let (hash_block, offset) = tree.position(block, level);
            let data = self.hash_block(hash_block, &want, repair)?;
            want.copy_from_slice(&data[offset..offset + size]);
        }
        Ok(want)
    }

    fn is_zero(&self, digest: &[u8]) -> bool {
        self.zero_digest.as_deref() == Some(digest)
    }

    /// `verity_fec_decode`.
    fn repair(&self, index: u64, want: &[u8]) -> Option<Vec<u8>> {
        self.fec.as_ref()?.decode(self, index, want)
    }

    fn validated_bit(&self, block: u64) -> Option<(&AtomicU64, u64)> {
        self.validated.as_ref()?.at(block)
    }

    /// Check data block `block`, read into `data` (`verity_verify_io`).
    /// `read` tells whether the device returned it: with parity, a block that
    /// cannot be read is rebuilt too.
    fn verify(&self, block: u64, data: &mut [u8], read: bool) -> Result<(), BlockIoError> {
        let bit = self.validated_bit(block);
        if read && bit.is_some_and(|(word, bit)| word.load(Ordering::Relaxed) & bit != 0) {
            return Ok(());
        }
        let repair: Repair<'_> = &|index: u64, want: &[u8]| self.repair(index, want);
        let want = self.expected(block, Some(repair))?;
        if self.is_zero(&want) {
            data.fill(0);
            return Ok(());
        }
        let mut good = read && self.tree.digest(data)? == want;
        if !good {
            // `verity_recheck`: a second read, into memory nobody else
            // writes to.
            if let Ok(again) = self.tree.read_data(block) {
                if self.tree.digest(&again)? == want {
                    data.copy_from_slice(&again);
                    good = true;
                }
            }
        }
        if good {
            if let Some((word, bit)) = bit {
                word.fetch_or(bit, Ordering::Relaxed);
            }
            return Ok(());
        }
        if let Some(fixed) = self.repair(block, &want) {
            data.copy_from_slice(&fixed);
            return Ok(());
        }
        if !read {
            return Err(BlockIoError::DriverError);
        }
        self.corrupted(BlockType::Data, block)
    }
}

fn log(message: &str) {
    let _ = writeln!(narf_console::Writer, "device-mapper: verity: {message}");
}

impl Target for Verity {
    fn name(&self) -> &'static str {
        "verity"
    }
    /// `verity_map`.
    fn read(&self, sector: u64, out: &mut [u8]) -> Result<(), BlockIoError> {
        let size = 1usize << self.tree.data_bits;
        let sectors = (size / SECTOR) as u64;
        if sector % sectors != 0 || out.len() % size != 0 {
            log("unaligned io");
            return Err(BlockIoError::DriverError);
        }
        let first = sector / sectors;
        let blocks = (out.len() / size) as u64;
        if first
            .checked_add(blocks)
            .is_none_or(|end| end > self.tree.data_blocks)
        {
            log("io out of range");
            return Err(BlockIoError::OutOfRange);
        }
        let whole = self.tree.data.read_sectors(sector, out);
        if let (Err(error), None) = (whole, &self.fec) {
            return Err(error);
        }
        for (block, data) in (first..).zip(out.chunks_exact_mut(size)) {
            // One bad block fails the whole request; find out which it was.
            let read = whole.is_ok() || self.tree.data.read_sectors(block * sectors, data).is_ok();
            self.verify(block, data, read)?;
        }
        Ok(())
    }
    fn write(&self, _sector: u64, _data: &[u8], _fua: bool) -> Result<(), BlockIoError> {
        Err(BlockIoError::DriverError)
    }
    fn discard(&self, _sector: u64, _sectors: u64) -> Result<(), BlockIoError> {
        Err(BlockIoError::DriverError)
    }
    /// V (valid) or C (corruption found); the constructor line.
    fn status(&self, kind: StatusType) -> String {
        let tree = &self.tree;
        if kind == StatusType::Info {
            let failed = self.failed.load(Ordering::Relaxed);
            return if failed { "C" } else { "V" }.into();
        }
        let mut out = format!(
            "{} {} {} {} {} {} {} {} ",
            tree.version,
            tree.data.text(),
            tree.hash.text(),
            1u32 << tree.data_bits,
            1u32 << tree.hash_bits,
            tree.data_blocks,
            tree.hash_start,
            tree.alg_name
        );
        push_hex(&mut out, &tree.root);
        out.push(' ');
        if tree.salt.is_empty() {
            out.push('-');
        } else {
            push_hex(&mut out, &tree.salt);
        }
        let mut options: Vec<String> = Vec::new();
        options.extend(self.mode.option().map(String::from));
        if self.zero_digest.is_some() {
            options.push("ignore_zero_blocks".into());
        }
        if self.validated.is_some() {
            options.push("check_at_most_once".into());
        }
        if self.tasklet {
            options.push("try_verify_in_tasklet".into());
        }
        if let Some(fec) = &self.fec {
            options.extend(fec.options());
        }
        if !options.is_empty() {
            let _ = write!(out, " {} {}", options.len(), options.join(" "));
        }
        out
    }
    fn spans(&self) -> Vec<Span<'_>> {
        alloc::vec![Span {
            device: &self.tree.data,
            start: 0,
            len: self.len,
        }]
    }
    fn flushes(&self) -> bool {
        false
    }
    /// `verity_io_hints`: requests are whole data blocks.
    fn io_hints(&self, limits: &mut Limits) {
        let block = 1u32 << self.tree.data_bits;
        limits.logical_block_size = limits.logical_block_size.max(block);
        limits.physical_block_size = limits.physical_block_size.max(block);
        limits.set_io_min(limits.logical_block_size);
    }
    /// `verity_postsuspend`: what was verified before may be checked again
    /// after, on a device that may have changed meanwhile.
    fn postsuspend(&self) {
        let old = {
            let mut cache = self.cache.lock();
            cache.order.clear();
            core::mem::take(&mut cache.blocks)
        };
        drop(old);
    }
}

fn push_hex(out: &mut String, bytes: &[u8]) {
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
}

/// `hex2bin` of the whole of `s`.
fn from_hex(s: &str) -> Option<Vec<u8>> {
    let digits: Option<Vec<u8>> = s.chars().map(|c| c.to_digit(16).map(|d| d as u8)).collect();
    let digits = digits.filter(|d| d.len() % 2 == 0)?;
    Some(digits.chunks_exact(2).map(|p| p[0] << 4 | p[1]).collect())
}

fn inval(message: &'static str) -> CtrError {
    CtrError::new(message, errno::EINVAL)
}

/// `sscanf(s, "%u%c") == 1`.
fn parse_u32(s: &str) -> Option<u32> {
    parse_sector(s).and_then(|v| v.try_into().ok())
}

/// A block size argument: a power of two no smaller than `device`'s blocks.
/// Returns its logarithm.
fn block_bits(s: &str, device: &TableDevice, max: u32) -> Option<u32> {
    parse_u32(s)
        .filter(|n| n.is_power_of_two() && *n >= device.lba_size() && *n >= 512 && *n <= max)
        .map(u32::trailing_zeros)
}

/// A number of blocks of `1 << bits` bytes whose sectors can be counted.
fn block_count(s: &str, bits: u32) -> Option<u64> {
    parse_sector(s).filter(|n| (n << (bits - 9)) >> (bits - 9) == *n)
}

/// The optional arguments.
struct Options {
    mode: Mode,
    ignore_zeroes: bool,
    at_most_once: bool,
    tasklet: bool,
    fec: fec::Options,
}

/// `verity_parse_opt_args`: `<number> [<name> [<value>]]+`.
fn options(
    context: &mut TargetContext<'_>,
    argv: &[String],
    data_bits: u32,
) -> Result<Options, CtrError> {
    /// `DM_VERITY_OPTS_MAX`, without the signature's two.
    const MAX: usize = 4 + fec::OPTION_ARGS;
    let mut out = Options {
        mode: Mode::Eio,
        ignore_zeroes: false,
        at_most_once: false,
        tasklet: false,
        fec: fec::Options::default(),
    };
    let Some((count, rest)) = argv.split_first() else {
        return Ok(out);
    };
    let bad_count = inval("Invalid number of feature args");
    let count = parse_u32(count).ok_or(bad_count)? as usize;
    if count > MAX {
        return Err(bad_count);
    }
    let mut args = rest.get(..count).ok_or(bad_count)?.iter();
    while let Some(arg) = args.next() {
        let name = arg.to_ascii_lowercase();
        let mode = [Mode::Logging, Mode::Restart, Mode::Panic]
            .into_iter()
            .find(|m| m.option() == Some(name.as_str()));
        if let Some(mode) = mode {
            if out.mode != Mode::Eio {
                return Err(inval("Conflicting error handling parameters"));
            }
            out.mode = mode;
            continue;
        }
        match name.as_str() {
            "ignore_zero_blocks" => out.ignore_zeroes = true,
            "check_at_most_once" => out.at_most_once = true,
            "try_verify_in_tasklet" => out.tasklet = true,
            _ if fec::is_option(&name) => {
                let value = args
                    .next()
                    .ok_or(inval("FEC feature arguments require a value"))?;
                out.fec.parse(context, &name, value, data_bits)?;
            }
            // `root_hash_sig_key_desc` too, as in a kernel without
            // CONFIG_DM_VERITY_VERIFY_ROOTHASH_SIG: better refused than
            // accepted unchecked.
            _ => return Err(inval("Unrecognized verity feature request")),
        }
    }
    Ok(out)
}

/// The levels of a tree over `data_blocks` blocks: the first block of each,
/// lowest first, and the block after the tree. The top level comes first on
/// the device.
fn layout(
    data_blocks: u64,
    per_block_bits: u32,
    hash_start: u64,
) -> Result<(Vec<u64>, u64), CtrError> {
    let mut count = 0;
    while data_blocks != 0
        && per_block_bits * count < 64
        && (data_blocks - 1) >> (per_block_bits * count) != 0
    {
        count += 1;
    }
    if count as usize > MAX_LEVELS {
        return Err(CtrError::new("Too many tree levels", errno::E2BIG));
    }
    let mut levels = alloc::vec![0; count as usize];
    let mut position = hash_start;
    for level in (0..count).rev() {
        levels[level as usize] = position;
        let covers = (level + 1) * per_block_bits;
        // ceil(data_blocks / 2^covers); one block covers everything from 2^64.
        let blocks = if covers >= 64 {
            1
        } else {
            ((data_blocks - 1) >> covers) + 1
        };
        position = position
            .checked_add(blocks)
            .ok_or(CtrError::new("Hash device offset overflow", errno::E2BIG))?;
    }
    Ok((levels, position))
}

/// `verity_ctr`: `<version> <data device> <hash device> <data block size>
/// <hash block size> <number of data blocks> <hash start block> <algorithm>
/// <digest> <salt> [<number of optional arguments> <optional arguments>]`.
pub(super) fn ctr(
    context: &mut TargetContext<'_>,
    params: &str,
) -> Result<Box<dyn Target>, CtrError> {
    if !context.read_only {
        return Err(inval("Device must be readonly"));
    }
    let argv = split_args(params);
    let [version, data, hash, data_size, hash_size, data_blocks, hash_start, alg_name, root, salt, optional @ ..] =
        argv.as_slice()
    else {
        return Err(inval("Not enough arguments"));
    };
    let version = parse_u32(version)
        .filter(|v| *v <= 1)
        .ok_or(inval("Invalid version"))? as u8;
    let data = context
        .get_device(data)
        .map_err(|e| CtrError::new("Data device lookup failed", e))?;
    let hash = context
        .get_device(hash)
        .map_err(|e| CtrError::new("Hash device lookup failed", e))?;
    let data_bits = block_bits(data_size, &data, MAX_DATA_BLOCK)
        .ok_or(inval("Invalid data device block size"))?;
    let hash_bits = block_bits(hash_size, &hash, MAX_HASH_BLOCK)
        .ok_or(inval("Invalid hash device block size"))?;
    let data_blocks = block_count(data_blocks, data_bits).ok_or(inval("Invalid data blocks"))?;
    if context.len > data_blocks << (data_bits - 9) {
        return Err(inval("Data device is too small"));
    }
    let hash_start = block_count(hash_start, hash_bits).ok_or(inval("Invalid hash start"))?;
    let tfm = api::alloc_hash(alg_name)
        .map_err(|_| CtrError::new("Cannot initialize hash function", errno::ENOENT))?;
    let digest_size = tfm.digest_size();
    if digest_size == 0 || (1usize << hash_bits) < digest_size * 2 {
        return Err(inval("Digest size too big"));
    }
    let root = from_hex(root)
        .filter(|r| r.len() == digest_size)
        .ok_or(inval("Invalid root digest"))?;
    let salt = if salt == "-" {
        Vec::new()
    } else {
        from_hex(salt).ok_or(inval("Invalid salt"))?
    };
    let options = options(context, optional, data_bits)?;

    let per_block_bits = ((1usize << hash_bits) / digest_size).ilog2();
    let (levels, hash_end) = layout(data_blocks, per_block_bits, hash_start)?;
    if hash.sectors() >> (hash_bits - 9) < hash_end {
        return Err(CtrError::new("Hash device is too small", errno::E2BIG));
    }
    let tree = Tree {
        version,
        data,
        hash,
        data_bits,
        hash_bits,
        data_blocks,
        hash_start,
        alg_name: alg_name.clone(),
        tfm,
        root,
        salt,
        per_block_bits,
        levels,
        hash_end,
    };
    let zero_digest = if options.ignore_zeroes {
        let zero = tree
            .digest(&alloc::vec![0u8; 1 << data_bits])
            .map_err(|_| inval("Cannot allocate zero digest"))?;
        Some(zero)
    } else {
        None
    };
    let validated = if options.at_most_once {
        // The bitset can only handle INT_MAX blocks.
        if data_blocks > i32::MAX as u64 {
            return Err(CtrError::new(
                "device too large to use check_at_most_once",
                errno::E2BIG,
            ));
        }
        let bits = Bitset::new(data_blocks).map_err(|_| {
            CtrError::new(
                "failed to allocate bitset for check_at_most_once",
                errno::ENOMEM,
            )
        })?;
        Some(bits)
    } else {
        None
    };
    let fec = options.fec.finish(&tree)?;
    Ok(Box::new(Verity {
        len: context.len,
        mode: options.mode,
        zero_digest,
        validated,
        tasklet: options.tasklet,
        fec,
        cache: IrqSafeSpinLock::new(Cache {
            blocks: TcbMap::new(),
            order: TcbMap::new(),
            clock: 0,
            max: (CACHE_BYTES >> hash_bits).max(4),
        }),
        failed: AtomicBool::new(false),
        reported: AtomicU32::new(0),
        event: context.event.clone(),
        tree,
    }))
}
