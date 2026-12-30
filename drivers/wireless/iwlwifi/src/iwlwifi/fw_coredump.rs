// SPDX-License-Identifier: GPL-2.0-only OR BSD-3-Clause
// SPDX-FileCopyrightText: NARF contributors

// Linux driver family: drivers/net/wireless/intel/iwlwifi/. See LICENSES.md.
//! The firmware error dump file (B28 part 3). Linux hands the ini dump
//! (fw_ini_dump.rs) to `dev_coredumpsg`: devcoredump keeps one dump per
//! device (a new one is dropped while it exists), readable for
//! `DEVCD_TIMEOUT` (5 minutes) from `/sys/class/devcoredump/devcdN/data`.
//! NARF has no devcoredump class; as the GPU drivers do, the dump is a
//! read-only file, `/sys/kernel/debug/iwlwifi/<pci device>/devcoredump`
//! (Linux's iwlwifi debugfs directory names), readable with CAP_SYSLOG
//! because it holds raw device memory.
use alloc::{boxed::Box, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_filesystem::{DirEntry, DirOps, FileOps, FileType, FsError, FsFuture, Mode, Stat};
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_arena::TcbArc;

/// `DEVCD_TIMEOUT`.
const TIMEOUT_NS: u64 = 5 * 60 * 1_000_000_000;
const CAP_SYSLOG: u32 = 34;
pub(in crate::iwlwifi) const FILE: &str = "devcoredump";
/// At most this many devices keep a dump (NARF claims few radios).
const MAX_DEVICES: usize = 8;

struct Dump {
    device: String,
    bytes: Arc<Vec<u8>>,
    at_ns: u64,
}

static DUMPS: IrqSafeSpinLock<Vec<Dump>> = IrqSafeSpinLock::new(Vec::new());
static REGISTERED: AtomicBool = AtomicBool::new(false);
static INO_BASE: AtomicU64 = AtomicU64::new(0);
const INO_SPAN: u64 = 2 * MAX_DEVICES as u64 + 1;

fn ino(offset: u64) -> u64 {
    INO_BASE.load(Ordering::Acquire) + offset
}

/// Whether a dump taken at `now_ns` replaces `existing` (`dev_coredumpm`
/// drops a new dump while the device's previous one is still there).
pub(in crate::iwlwifi) fn replaces(existing_at_ns: Option<u64>, now_ns: u64) -> bool {
    existing_at_ns.is_none_or(|at| now_ns.saturating_sub(at) >= TIMEOUT_NS)
}

/// `dev_coredumpsg` for `device` (its PCI name). Returns whether the dump
/// was kept.
pub(in crate::iwlwifi) fn publish(device: String, bytes: Vec<u8>) -> bool {
    // Read through debugfs from any domain; the worker that takes the dump
    // runs in the driver's, and so does what it hands over.
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    let (device, bytes) = (device.clone(), bytes.clone());
    if !REGISTERED.swap(true, Ordering::AcqRel) {
        INO_BASE.store(
            narf_filesystem::debugfs::alloc_ino_range(INO_SPAN),
            Ordering::Release,
        );
        let _ = narf_filesystem::debugfs::register_dir("iwlwifi", TcbArc::new(Root));
    }
    let now = narf_time::wall::monotonic_ns();
    let mut dumps = DUMPS.lock();
    let index = dumps.iter().position(|d| d.device == device);
    if !replaces(index.map(|i| dumps[i].at_ns), now) {
        return false;
    }
    let dump = Dump {
        device,
        bytes: Arc::new(bytes),
        at_ns: now,
    };
    match index {
        Some(index) => dumps[index] = dump,
        None if dumps.len() < MAX_DEVICES => dumps.push(dump),
        None => return false,
    }
    true
}

/// The live (unexpired) dump of a device and its slot.
fn current(device: &str) -> Option<(usize, Arc<Vec<u8>>)> {
    let now = narf_time::wall::monotonic_ns();
    let dumps = DUMPS.lock();
    dumps
        .iter()
        .enumerate()
        .find(|(_, d)| d.device == device && now.saturating_sub(d.at_ns) < TIMEOUT_NS)
        .map(|(index, d)| (index, d.bytes.clone()))
}

fn devices() -> Vec<(usize, String)> {
    let now = narf_time::wall::monotonic_ns();
    DUMPS
        .lock()
        .iter()
        .enumerate()
        .filter(|(_, d)| now.saturating_sub(d.at_ns) < TIMEOUT_NS)
        .map(|(index, d)| (index, d.device.clone()))
        .collect()
}

fn dir_identity(ino: u64) -> (usize, u64, u64) {
    (narf_filesystem::debugfs::attrs().dev as usize, 0, ino)
}

/// `/sys/kernel/debug/iwlwifi`.
#[derive(Debug)]
struct Root;

impl DirOps for Root {
    fn ino(&self) -> u64 {
        ino(0)
    }
    fn dcache_identity(&self) -> (usize, u64, u64) {
        dir_identity(self.ino())
    }
    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::debugfs::attrs()
    }
    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        None
    }
    fn lookup_dir(&self, name: &str) -> Option<TcbArc<dyn DirOps>> {
        let (slot, device) = devices().into_iter().find(|(_, d)| d == name)?;
        Some(TcbArc::new(DeviceDir { slot, device }))
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(devices().into_iter().map(|(_, device)| DirEntry {
            name: device.into(),
            file_type: FileType::Dir,
        }))
    }
}

/// `iwlwifi/<device>`.
#[derive(Debug)]
struct DeviceDir {
    slot: usize,
    device: String,
}

impl DirOps for DeviceDir {
    fn ino(&self) -> u64 {
        ino(1 + 2 * self.slot as u64)
    }
    fn dcache_identity(&self) -> (usize, u64, u64) {
        dir_identity(self.ino())
    }
    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        narf_filesystem::debugfs::attrs()
    }
    fn lookup(&self, name: &str) -> Option<TcbArc<dyn FileOps>> {
        (name == FILE).then(|| {
            TcbArc::new(Node {
                slot: self.slot,
                device: self.device.clone(),
            }) as TcbArc<dyn FileOps>
        })
    }
    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::once(DirEntry {
            name: FILE.into(),
            file_type: FileType::File,
        }))
    }
}

fn stat(size: u64) -> Stat {
    Stat {
        size,
        blocks: 0,
        mode: Mode {
            file_type: FileType::File,
            perms: 0o400,
        },
        mtime_cycles: 0,
    }
}

fn capable() -> Result<(), FsError> {
    if narf_filesystem::caller_capable(CAP_SYSLOG) {
        Ok(())
    } else {
        Err(FsError::OperationNotPermitted)
    }
}

/// The `devcoredump` node: each open takes the dump present then.
#[derive(Debug)]
struct Node {
    slot: usize,
    device: String,
}

impl FileOps for Node {
    fn open_instance_checked(&self, write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        capable()?;
        if write {
            return Err(FsError::ReadOnly);
        }
        let (_, bytes) = current(&self.device).ok_or(FsError::NotFound)?;
        Ok(Some(TcbArc::new(File { bytes })))
    }
    fn read<'a>(&'a self, _offset: u64, _output: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::OperationNotPermitted) })
    }
    fn write<'a>(&'a self, _offset: u64, _input: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        let _ = self.slot;
        stat(current(&self.device).map_or(0, |(_, b)| b.len() as u64))
    }
}

struct File {
    bytes: Arc<Vec<u8>>,
}

impl core::fmt::Debug for File {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("IwlCoredumpFile")
            .field("len", &self.bytes.len())
            .finish()
    }
}

impl FileOps for File {
    fn read<'a>(&'a self, offset: u64, output: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move {
            capable()?;
            let Some(bytes) = usize::try_from(offset)
                .ok()
                .and_then(|offset| self.bytes.get(offset..))
            else {
                return Ok(0);
            };
            let count = bytes.len().min(output.len());
            output[..count].copy_from_slice(&bytes[..count]);
            Ok(count)
        })
    }
    fn write<'a>(&'a self, _offset: u64, _input: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::ReadOnly) })
    }
    fn stat(&self) -> Stat {
        stat(self.bytes.len() as u64)
    }
}
