// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Linux references (v7.1-rc5, ecd997b0189a): security/keys/proc.c,
// security/keys/sysctl.c, security/keys/key.c (the quota defaults).

//! `/proc/keys`, `/proc/key-users` and `/proc/sys/kernel/keys/*`.
//!
//! The keys live in narf-userspace, above this crate. It installs a
//! [`KeyTables`], which hands out the two tables bound to whoever opens them
//! (`file->f_cred`). The limits are stored here and read back by the key
//! service, so the sysctls work the same with or without one.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicU32, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_lib::sync::IrqSafeSpinLock;

use super::sys::{register_sysctl, SysctlEntry};
use super::{register_proc, slice_read, ProcDynFile, ProcFile};
use crate::{FileOps, FsError};

/// Where the two tables come from.
pub trait KeyTables: Sync {
    /// `/proc/keys` as the calling task may see it from now on.
    fn keys(&self) -> Arc<dyn ProcFile>;
    /// `/proc/key-users` as the calling task may see it from now on.
    fn key_users(&self) -> Arc<dyn ProcFile>;
    /// Count one more key of `bytes` bytes for the user `uid`; `false` when
    /// that is more than their quota ([`quota_of`]).
    fn charge(&self, uid: u32, bytes: usize) -> bool;
    /// That key is gone.
    fn uncharge(&self, uid: u32, bytes: usize);
}

static TABLES: IrqSafeSpinLock<Option<&'static dyn KeyTables>> = IrqSafeSpinLock::new(None);

/// Install the key service's tables. The last one wins.
pub fn install_key_tables(tables: &'static dyn KeyTables) {
    *TABLES.lock() = Some(tables);
}

fn tables() -> Option<&'static dyn KeyTables> {
    *TABLES.lock()
}

/// A key that this crate holds for a user. It counts in the user's quota
/// with the keys of the key service, for as long as this lives.
pub struct HeldKey {
    uid: u32,
    bytes: usize,
    tables: Option<&'static dyn KeyTables>,
}

impl HeldKey {
    /// A key of `bytes` bytes for the user `uid` (`key_alloc` with
    /// `KEY_ALLOC_IN_QUOTA`), or `EDQUOT`. Before the key service is up there
    /// are no users to count for.
    pub fn new(uid: u32, bytes: usize) -> Result<Self, FsError> {
        let tables = tables();
        if tables.is_some_and(|tables| !tables.charge(uid, bytes)) {
            return Err(FsError::QuotaExceeded);
        }
        Ok(Self { uid, bytes, tables })
    }
}

impl Drop for HeldKey {
    fn drop(&mut self) {
        if let Some(tables) = self.tables {
            tables.uncharge(self.uid, self.bytes);
        }
    }
}

impl core::fmt::Debug for HeldKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("HeldKey")
            .field("uid", &self.uid)
            .field("bytes", &self.bytes)
            .finish_non_exhaustive()
    }
}

// ── the tables ───────────────────────────────────────────────────

#[derive(Copy, Clone, Debug)]
enum Table {
    Keys,
    KeyUsers,
}

impl Table {
    /// The table for the calling task; `None` before the key service is up.
    fn for_caller(self) -> Option<Arc<dyn ProcFile>> {
        let tables = tables()?;
        Some(match self {
            Table::Keys => tables.keys(),
            Table::KeyUsers => tables.key_users(),
        })
    }
}

impl ProcFile for Table {
    fn read(&self) -> Vec<u8> {
        self.for_caller()
            .map_or_else(Vec::new, |table| table.read())
    }

    /// The rows depend on the opener's credential and not on who reads.
    fn open(&self, ino: u64, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        Ok(self.for_caller().map(|table| {
            let file = Arc::new(OpenTable {
                table,
                contents: IrqSafeSpinLock::new(None),
            });
            let sysctl = None;
            TcbArc::new(ProcDynFile { file, ino, sysctl }) as TcbArc<dyn FileOps>
        }))
    }
}

/// One open table. A read from the start takes a new picture, and the reads
/// after it go on in the same one.
#[derive(Debug)]
struct OpenTable {
    table: Arc<dyn ProcFile>,
    contents: IrqSafeSpinLock<Option<Arc<[u8]>>>,
}

impl ProcFile for OpenTable {
    fn read(&self) -> Vec<u8> {
        self.table.read()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, FsError> {
        let kept = match offset {
            0 => None,
            _ => self.contents.lock().clone(),
        };
        let bytes = match kept {
            Some(bytes) => bytes,
            None => {
                // Without the lock: the key service takes its own.
                let fresh: Arc<[u8]> = Arc::from(self.table.read());
                let old = self.contents.lock().replace(fresh.clone());
                drop(old);
                fresh
            }
        };
        slice_read(&bytes, offset, buf)
    }
}

// ── the limits ───────────────────────────────────────────────────

/// `key_quota_maxkeys`, `key_quota_maxbytes`, `key_quota_root_maxkeys`,
/// `key_quota_root_maxbytes`, `key_gc_delay`, `persistent_keyring_expiry`.
static MAXKEYS: AtomicU32 = AtomicU32::new(200);
static MAXBYTES: AtomicU32 = AtomicU32::new(20_000);
static ROOT_MAXKEYS: AtomicU32 = AtomicU32::new(1_000_000);
static ROOT_MAXBYTES: AtomicU32 = AtomicU32::new(25_000_000);
static GC_DELAY: AtomicU32 = AtomicU32::new(5 * 60);
static PERSISTENT_EXPIRY: AtomicU32 = AtomicU32::new(3 * 24 * 3600);

/// How many keys the user `uid` may have in quota, and how many bytes.
pub fn quota_of(uid: u32) -> (usize, usize) {
    let (keys, bytes) = if uid == 0 {
        (&ROOT_MAXKEYS, &ROOT_MAXBYTES)
    } else {
        (&MAXKEYS, &MAXBYTES)
    };
    (
        keys.load(Ordering::Relaxed) as usize,
        bytes.load(Ordering::Relaxed) as usize,
    )
}

/// Seconds between a key's end and the removal of its links.
pub fn gc_delay() -> u32 {
    GC_DELAY.load(Ordering::Relaxed)
}

/// Seconds that a persistent keyring lives after its last use.
pub fn persistent_expiry() -> u32 {
    PERSISTENT_EXPIRY.load(Ordering::Relaxed)
}

fn show(limit: &AtomicU32) -> String {
    alloc::format!("{}\n", limit.load(Ordering::Relaxed))
}

/// `proc_dointvec_minmax` with `extra2 = SYSCTL_INT_MAX`.
fn store(limit: &AtomicU32, min: u32, value: &str) -> Result<(), FsError> {
    let value: i64 = value.trim().parse().map_err(|_| FsError::InvalidData)?;
    match u32::try_from(value) {
        Ok(value) if value >= min && value <= i32::MAX as u32 => {
            limit.store(value, Ordering::Relaxed);
            Ok(())
        }
        _ => Err(FsError::InvalidData),
    }
}

/// `init_security_keys_sysctls` and `key_proc_init`.
pub(super) fn register() {
    register_proc("keys", Arc::new(Table::Keys));
    register_proc("key-users", Arc::new(Table::KeyUsers));
    macro_rules! limit {
        ($name:literal, $limit:ident, $min:literal) => {
            register_sysctl(SysctlEntry {
                path: concat!("kernel/keys/", $name),
                read: || show(&$limit),
                write: Some(|value| store(&$limit, $min, value)),
                perms: 0o644,
            })
        };
    }
    limit!("maxkeys", MAXKEYS, 1);
    limit!("maxbytes", MAXBYTES, 1);
    limit!("root_maxkeys", ROOT_MAXKEYS, 1);
    limit!("root_maxbytes", ROOT_MAXBYTES, 1);
    limit!("gc_delay", GC_DELAY, 0);
    limit!("persistent_keyring_expiry", PERSISTENT_EXPIRY, 0);
}

use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_sys_kernel_keys_limits() -> TestResult {
    use super::{lookup_registry, ProcNodeSnapshot};
    register();
    for (name, default, below) in [
        ("maxkeys", "200\n", "0\n"),
        ("maxbytes", "20000\n", "0\n"),
        ("root_maxkeys", "1000000\n", "0\n"),
        ("root_maxbytes", "25000000\n", "0\n"),
        ("gc_delay", "300\n", "-1\n"),
        ("persistent_keyring_expiry", "259200\n", "-1\n"),
    ] {
        let Some(ProcNodeSnapshot::File(file)) = lookup_registry(&["sys", "kernel", "keys", name])
        else {
            return TestResult::Fail("a /proc/sys/kernel/keys file is missing");
        };
        if file.read() != default.as_bytes() || file.perms() != 0o644 {
            return TestResult::Fail("a key limit has the wrong default or mode");
        }
        if file.write(below.as_bytes()).is_ok()
            || file.write(b"2147483648\n").is_ok()
            || file.read() != default.as_bytes()
        {
            return TestResult::Fail("a key limit took a value out of range");
        }
        let changed = file.write(b"17\n").is_ok() && file.read() == b"17\n";
        let restored = file.write(default.as_bytes()).is_ok();
        if !changed || !restored {
            return TestResult::Fail("a key limit could not be written");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs/keys", smoke_sys_kernel_keys_limits);
