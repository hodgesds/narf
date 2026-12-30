// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/*` sysctl framework.
//!
//! Sysctls are key-value tunables exposed under `/proc/sys/<path>`.
//! The framework sits on top of `procfs::register_proc`: each key
//! maps to one `ProcFile` registered at `"sys/<path>"`.
//!
//! ## Design
//!
//! `SysctlEntry` holds a read closure and an optional write closure
//! rather than a raw value cell so subsystems can back a key with any
//! live state (an `AtomicUsize`, a `Mutex<String>`, etc.) without
//! the framework needing to know the storage type.
//!
//! Linux ref: `kernel/sysctl.c` `ctl_table` array + `proc_dointvec` /
//! `proc_dostring` handlers; `fs/proc/proc_sysctl.c` registration.
//!
//! ## Permissions
//!
//! `perms` is a 9-bit Unix mode stored in the `SysctlEntry`. Read-only keys
//! use 0o444; writable keys use 0o644. It reaches `stat(2)`, and the check that
//! `open(2)`, `access(2)` and each read and write make of a sysctl
//! (`sysctl_perm`), through `ProcFile::perms`.
//!
//! It did not always. The framework used to derive the stat mode from
//! `writable()` alone and return `Mode::FILE_RW` — 0o666 — while this field
//! sat unread "for future Stage-4 permission checks". Proc files are
//! root-owned, so the `other` write bit in 0o666 is the whole story: every
//! writable key under `/proc/sys` was world-writable, and an unprivileged
//! task could set the hostname, enable IP forwarding, or change the
//! overcommit policy. Linux reports 0644 root:root and refuses the open.

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;

use narf_lib::sync::OnceLock;

use super::{register_proc, ProcFile};
use crate::FsError;

// ── Type alias ───────────────────────────────────────────────────

/// Write handler for a sysctl key: receives the trimmed value string,
/// returns `Ok(())` or an `FsError`.
type SysctlWriteFn = Option<fn(&str) -> Result<(), FsError>>;

// ── Public entry descriptor ─────────────────────────────────────

/// One sysctl key descriptor. Pass to `register_sysctl`.
///
/// `path` is relative to `/proc/sys/`, e.g. `"kernel/hostname"`.
/// `read`  is called on every open.
/// `write` is `None` for read-only keys; for writable keys it
///         receives the trimmed string value from the write syscall
///         and returns `Ok(())` or an `FsError`.
/// `perms` is the 9-bit Unix permission word (0o444 r/o, 0o644 r/w).
pub struct SysctlEntry {
    pub path: &'static str,
    pub read: fn() -> String,
    pub write: SysctlWriteFn,
    pub perms: u16,
}

impl core::fmt::Debug for SysctlEntry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SysctlEntry")
            .field("path", &self.path)
            .field("writable", &self.write.is_some())
            .field("perms", &self.perms)
            .finish()
    }
}

/// Register one sysctl key. The file appears at
/// `/proc/sys/<entry.path>`. Intermediate directories are created
/// automatically by the underlying `register_proc` machinery.
///
/// Idempotent: a second call at the same path replaces the first.
///
/// Linux ref: `register_sysctl_table` / `register_sysctl_paths`
/// in `kernel/sysctl.c`.
pub fn register_sysctl(entry: SysctlEntry) {
    let _shared = narf_lib::shared_alloc::SharedAllocScope::enter();
    let path = alloc::format!("sys/{}", entry.path.trim_matches('/'));
    register_proc(
        &path,
        Arc::new(SysctlProcFile {
            read_fn: entry.read,
            write_fn: entry.write,
            perms: entry.perms,
            net: NetKey::of(&path),
            namespace: None,
        }),
    );
}

// ── Who may ──────────────────────────────────────────────────────

/// Gives of a mode the three bits that are the calling task's.
static CALLERS_BITS: OnceLock<fn(u16) -> u16> = OnceLock::new();

/// Install what gives of a sysctl's mode the three bits that are the calling
/// task's (`test_perm`): the owner's for the host's root and the group's for a
/// member of the host's root group, by the effective ids.
pub fn install_callers_bits(bits: fn(u16) -> u16) {
    let _ = CALLERS_BITS.set(bits);
}

/// Before anything is installed there is no task, and the kernel is as the host's
/// root.
pub(super) fn callers_bits(mode: u16) -> u16 {
    CALLERS_BITS.get().map_or(mode >> 6, |bits| bits(mode))
}

// ── ProcFile adapter ─────────────────────────────────────────────

/// What the network namespaces but the initial one have of a key that is one value for
/// the machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NetKey {
    /// It is no key below `net/`.
    No,
    /// They see it, and a write there is EPERM ([`super::sys_net::may_write_shared`]).
    Shared,
    /// `sysctl_core_net_init` takes the write bits off its mode there.
    ReadOnly,
    /// `net_core_table`: they have no such key.
    InitialAlone,
}

impl NetKey {
    /// Of the key at `path` below `/proc`.
    fn of(path: &str) -> Self {
        match path.strip_prefix("sys/net/") {
            None => Self::No,
            Some("core/rmem_max" | "core/wmem_max" | "core/rmem_default" | "core/wmem_default") => {
                Self::ReadOnly
            }
            Some(key) if key.starts_with("core/") => Self::InitialAlone,
            Some(_) => Self::Shared,
        }
    }
}

/// `ProcFile` adapter for a sysctl entry. Dispatches `read`/`write`
/// through the closures supplied to `register_sysctl`.
#[derive(Clone, Copy)]
struct SysctlProcFile {
    read_fn: fn() -> String,
    write_fn: SysctlWriteFn,
    /// The entry's declared mode. This used to be stored on `SysctlEntry`
    /// and dropped on the floor here, so every writable key was reported
    /// 0666 and any task could write it.
    perms: u16,
    /// A `net/` key: one value for the machine, which only the initial network
    /// namespace changes.
    net: NetKey,
    /// The network namespace that a lookup bound a `net/` key to.
    namespace: Option<u64>,
}

impl core::fmt::Debug for SysctlProcFile {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("SysctlProcFile")
            .field("writable", &self.write_fn.is_some())
            .finish()
    }
}

impl ProcFile for SysctlProcFile {
    fn net_ns_id(&self) -> Option<u64> {
        (self.net == NetKey::InitialAlone).then_some(0)
    }

    fn net_view(&self, target: Option<u64>) -> Option<Arc<dyn ProcFile>> {
        if self.net == NetKey::No || target.is_some() {
            return None;
        }
        let namespace = super::net::callers_net_ns_id();
        Some(Arc::new(Self { namespace, ..*self }))
    }

    fn read(&self) -> Vec<u8> {
        (self.read_fn)().into_bytes()
    }

    fn writable(&self) -> bool {
        self.write_fn.is_some()
    }

    fn perms(&self) -> u16 {
        let here = || self.namespace.or_else(super::net::callers_net_ns_id);
        if self.net == NetKey::ReadOnly && here().is_some_and(|net_ns| net_ns != 0) {
            self.perms & !0o222
        } else {
            self.perms
        }
    }

    fn write(&self, buf: &[u8]) -> Result<usize, FsError> {
        let handler = match self.write_fn {
            Some(f) => f,
            None => return Err(FsError::ReadOnly),
        };
        if self.net != NetKey::No {
            super::sys_net::may_write_shared(self.namespace)?;
        }
        // Convert the byte slice to UTF-8, stripping a trailing newline
        // if present (Linux userspace writes "value\n").
        let s = core::str::from_utf8(buf).map_err(|_| FsError::InvalidData)?;
        let trimmed = s.trim_end_matches('\n').trim();
        handler(trimmed)?;
        Ok(buf.len())
    }
}

// ── Tests ────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_lib::sync::IrqSafeSpinLock;

use super::{lookup_registry, unregister_proc, ProcNodeSnapshot};

/// Register a read-only key and verify read returns the value.
fn smoke_sysctl_register_readonly_read() -> TestResult {
    static CALLS: IrqSafeSpinLock<u32> = IrqSafeSpinLock::new(0);
    fn read_fn() -> String {
        *CALLS.lock() += 1;
        String::from("hello\n")
    }
    let path = "sys/test/smoke_ro";
    register_sysctl(SysctlEntry {
        path: "test/smoke_ro",
        read: read_fn,
        write: None,
        perms: 0o444,
    });
    let snap = lookup_registry(&["sys", "test", "smoke_ro"]);
    let ok = match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let bytes = f.read();
            bytes == b"hello\n"
        }
        _ => false,
    };
    unregister_proc(path);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("sysctl read-only key did not return expected value")
    }
}
kernel_test_in!("filesystem/procfs/sys", smoke_sysctl_register_readonly_read);

/// Register a writable key, write "42" → handler called with "42".
fn smoke_sysctl_writable_write_calls_handler() -> TestResult {
    static GOT: IrqSafeSpinLock<Option<String>> = IrqSafeSpinLock::new(None);
    fn read_fn() -> String {
        String::from("0\n")
    }
    fn write_fn(v: &str) -> Result<(), FsError> {
        *GOT.lock() = Some(v.to_string());
        Ok(())
    }
    let path = "sys/test/smoke_rw";
    register_sysctl(SysctlEntry {
        path: "test/smoke_rw",
        read: read_fn,
        write: Some(write_fn),
        perms: 0o644,
    });
    let snap = lookup_registry(&["sys", "test", "smoke_rw"]);
    let ok = match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let result = f.write(b"42\n");
            result.is_ok() && GOT.lock().as_deref() == Some("42")
        }
        _ => false,
    };
    unregister_proc(path);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("sysctl writable write did not call handler with trimmed value")
    }
}
kernel_test_in!(
    "filesystem/procfs/sys",
    smoke_sysctl_writable_write_calls_handler
);

/// Writing to a read-only key returns FsError::ReadOnly.
fn smoke_sysctl_readonly_write_returns_error() -> TestResult {
    fn read_fn() -> String {
        String::from("42\n")
    }
    let path = "sys/test/smoke_ro_write";
    register_sysctl(SysctlEntry {
        path: "test/smoke_ro_write",
        read: read_fn,
        write: None,
        perms: 0o444,
    });
    let snap = lookup_registry(&["sys", "test", "smoke_ro_write"]);
    let ok = match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            matches!(f.write(b"99\n"), Err(FsError::ReadOnly))
        }
        _ => false,
    };
    unregister_proc(path);
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("read-only sysctl write did not return ReadOnly")
    }
}
kernel_test_in!(
    "filesystem/procfs/sys",
    smoke_sysctl_readonly_write_returns_error
);
