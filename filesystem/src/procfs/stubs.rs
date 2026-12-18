// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc` arch-divergence policy stubs.
//!
//! These keys must exist so standard tools don't crash on open/read, but
//! they return fixed stub values because the corresponding Linux subsystem
//! has no NARF equivalent.  Each entry documents the canonical Linux
//! semantics and what to do when the subsystem is eventually added.
//!
//! Stubs in this file:
//!
//! | path                               | value     | reason |
//! |------------------------------------|-----------|--------|
//! | /proc/cgroups                      | hdr/live  | controller list when enabled |
//! | /proc/keys                         | ""        | no keyring subsystem |
//! | /proc/key-users                    | ""        | no keyring subsystem |
//! | /proc/sys/kernel/keys/maxkeys      | "200\n"   | no keyring subsystem |
//! | /proc/sys/user/max_*_namespaces    | "0\n"     | namespace support disabled in this build |
//! | (container builds)                 | INT_MAX   | real ucount limits, writable (#4120) |
//! | /proc/sys/kernel/unprivileged_userns_clone | 0/1 | userns clone policy (#4120) |
//!
//! NOTE: `/proc/<pid>/cgroup` is a per-task stub that lives in `pid_ext.rs`
//! because it is served through the per-pid `DirOps` path.
//! `/proc/<pid>/personality` and `/proc/<pid>/wchan` were listed here too;
//! both now report real per-task state (the personality word, and the
//! syscall a parked task is blocked in) and are no longer stubs.
//!
//! NOTE: `/proc/sys/kernel/modprobe` is implemented in `sys_kernel.rs`
//! and is intentionally NOT duplicated here.
//!
//! NOTE: `/proc/sys/kernel/ns_last_pid` is NOT a stub: it is the pid
//! allocator's cursor, served from `sys_kernel.rs` through hooks
//! narf-userspace installs.

extern crate alloc;

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use super::sys::{register_sysctl, SysctlEntry};
use super::{register_proc, ProcFile};

// ── /proc/cgroups ────────────────────────────────────────────────
//
// Linux: this file lists every cgroup subsystem (cpu, memory, …) with
// its hierarchy ID, number of cgroups, and enabled flag.
// NARF has no cgroup hierarchy. We emit the header line only so parsers
// that check for the file's presence (systemd, Docker, runc) don't see
// ENOENT.  When a cgroupfs is added, replace this with a renderer that
// walks the real subsystem table.

#[derive(Debug)]
struct CgroupsFile;

impl ProcFile for CgroupsFile {
    fn read(&self) -> Vec<u8> {
        // Header only — no subsystem entries.
        // Linux ref: kernel/cgroup/cgroup.c::proc_cgroupstats_show.
        // With the cgroup feature this routes through cgroupfs (which
        // lists available controllers — none in the base feature, so
        // the output is identical until a controller sub-feature lands).
        #[cfg(feature = "cgroup")]
        {
            crate::cgroupfs::proc_cgroups()
        }
        #[cfg(not(feature = "cgroup"))]
        {
            b"#subsys_name\thierarchy\tnum_cgroups\tenabled\n".to_vec()
        }
    }
}

// ── /proc/keys ──────────────────────────────────────────────────
//
// Linux: lists every key held by the calling task's keyring, one per
// line. NARF has no keyring subsystem (security/keys/).  Return empty
// so tools that cat this file get a clean result rather than ENOENT.
// When the keyring subsystem lands, replace with a real renderer.

#[derive(Debug)]
struct KeysFile;

impl ProcFile for KeysFile {
    fn read(&self) -> Vec<u8> {
        // No keyring subsystem in NARF. Return empty (not ENOENT).
        // Linux ref: security/keys/proc.c::proc_keys_show.
        Vec::new()
    }
}

// ── /proc/key-users ─────────────────────────────────────────────
//
// Linux: lists per-uid keyring quota (nkeys/nikeys/qnkeys/qnbytes).
// NARF has no keyring subsystem. Return empty.
// When the keyring subsystem lands, replace with a real renderer.

#[derive(Debug)]
struct KeyUsersFile;

impl ProcFile for KeyUsersFile {
    fn read(&self) -> Vec<u8> {
        // No keyring subsystem in NARF. Return empty (not ENOENT).
        // Linux ref: security/keys/proc.c::proc_key_users_show.
        Vec::new()
    }
}

// ── /proc/sys/kernel/keys/maxkeys ───────────────────────────────
//
// Linux: per-uid limit on the number of keys that can be held in a
// keyring (default 200).  NARF has no keyring subsystem; expose the
// Linux default so tools that probe this sysctl don't get ENOENT.
// When the keyring subsystem lands, back this with a real atomic.

fn read_maxkeys() -> String {
    // Linux default is 200. NARF has no keyring subsystem; we expose
    // the default so probes don't get ENOENT.
    // Linux ref: security/keys/sysctl.c::key_quota_maxkeys.
    String::from("200\n")
}

// ── /proc/sys/user/* ────────────────────────────────────────────
//
// Linux: per-user limits on namespace counts. These are meaningful
// only when the corresponding namespace type exists in the kernel.
// In builds without the `container` feature none of these namespace types
// is compiled, so all limits are 0. Container-enabled builds publish
// the real limits: Linux `init_user_ns.ucount_max[]` defaults to
// `INT_MAX` for every type, mode 0644, writes range-checked
// 0..=INT_MAX (`proc_dointvec_minmax`, `kernel/ucount.c`).
//
// Enforcement: narf-userspace charges each unshare creation
// against these limits per real uid (`inc_ucount`, #4120);
// clone(CLONE_NEW*) charging and release on namespace teardown
// remain the remainder.
//
// Linux ref: kernel/ucount.c::create_user_ns_sysctl_table.

#[cfg(not(feature = "container"))]
fn read_zero() -> String {
    String::from("0\n")
}

/// `init_user_ns.ucount_max[]`: `INT_MAX` per type by default.
#[cfg(feature = "container")]
static UCOUNT_MAX: [core::sync::atomic::AtomicI32; 8] = [
    core::sync::atomic::AtomicI32::new(i32::MAX),
    core::sync::atomic::AtomicI32::new(i32::MAX),
    core::sync::atomic::AtomicI32::new(i32::MAX),
    core::sync::atomic::AtomicI32::new(i32::MAX),
    core::sync::atomic::AtomicI32::new(i32::MAX),
    core::sync::atomic::AtomicI32::new(i32::MAX),
    core::sync::atomic::AtomicI32::new(i32::MAX),
    core::sync::atomic::AtomicI32::new(i32::MAX),
];

/// Current `max_*_namespaces` limit by ucount index (0=user,
/// 1=pid, 2=net, 3=mnt, 4=ipc, 5=uts, 6=cgroup, 7=time), for
/// the creation-path enforcement in narf-userspace (#4120).
/// Non-container builds publish 0, as the sysctl does.
pub fn ucount_max(index: usize) -> i64 {
    #[cfg(feature = "container")]
    {
        UCOUNT_MAX.get(index).map_or(0, |v| {
            i64::from(v.load(core::sync::atomic::Ordering::Relaxed))
        })
    }
    #[cfg(not(feature = "container"))]
    {
        let _ = index;
        0
    }
}

#[cfg(feature = "container")]
fn ucount_read<const I: usize>() -> String {
    alloc::format!(
        "{}\n",
        UCOUNT_MAX[I].load(core::sync::atomic::Ordering::Relaxed)
    )
}

#[cfg(feature = "container")]
fn ucount_write<const I: usize>(value: &str) -> Result<(), crate::FsError> {
    // proc_dointvec_minmax with extra1=0, extra2=INT_MAX: a value
    // outside 0..=INT_MAX (including negatives and overflow) is
    // -EINVAL and leaves the limit unchanged.
    let parsed: i64 = value
        .trim()
        .parse()
        .map_err(|_| crate::FsError::InvalidData)?;
    if !(0..=i64::from(i32::MAX)).contains(&parsed) {
        return Err(crate::FsError::InvalidData);
    }
    UCOUNT_MAX[I].store(parsed as i32, core::sync::atomic::Ordering::Relaxed);
    Ok(())
}

// ── /proc/sys/kernel/unprivileged_userns_clone ───────────────────
//
// Debian/Ubuntu kernel patch surface (not upstream): 1 allows
// unprivileged user-namespace creation, 0 restricts it to
// privileged callers. Container builds default to 1, matching
// the unprivileged creation those builds permit today; builds
// without the container feature have no user namespaces and
// report 0 read-only, like the max_*_namespaces stubs above.
//
// LINUX-GAP (#4120 remainder): the value is stored and
// range-checked but not yet enforced at CLONE_NEWUSER; writing
// 0 does not yet refuse unprivileged creation. Stored surface
// first, enforcement with the ucount counting follow-on.

#[cfg(feature = "container")]
static UNPRIVILEGED_USERNS_CLONE: core::sync::atomic::AtomicI32 =
    core::sync::atomic::AtomicI32::new(1);

#[cfg(feature = "container")]
fn unprivileged_userns_clone_read() -> String {
    alloc::format!(
        "{}\n",
        UNPRIVILEGED_USERNS_CLONE.load(core::sync::atomic::Ordering::Relaxed)
    )
}

#[cfg(feature = "container")]
fn unprivileged_userns_clone_write(value: &str) -> Result<(), crate::FsError> {
    // proc_dointvec_minmax with extra1=0, extra2=1.
    let parsed: i64 = value
        .trim()
        .parse()
        .map_err(|_| crate::FsError::InvalidData)?;
    if !(0..=1).contains(&parsed) {
        return Err(crate::FsError::InvalidData);
    }
    UNPRIVILEGED_USERNS_CLONE.store(parsed as i32, core::sync::atomic::Ordering::Relaxed);
    Ok(())
}

// ── Registration ─────────────────────────────────────────────────

/// Register every arch-divergence stub. Called once from boot init;
/// idempotent via `register_proc` / `register_sysctl` semantics.
pub fn register_all() {
    // /proc top-level files.
    register_proc("cgroups", Arc::new(CgroupsFile));
    register_proc("keys", Arc::new(KeysFile));
    register_proc("key-users", Arc::new(KeyUsersFile));

    // /proc/sys/kernel/keys/maxkeys — no keyring subsystem.
    register_sysctl(SysctlEntry {
        path: "kernel/keys/maxkeys",
        read: read_maxkeys,
        write: None,
        perms: 0o444,
    });

    #[cfg(not(feature = "container"))]
    register_sysctl(SysctlEntry {
        path: "kernel/unprivileged_userns_clone",
        read: read_zero,
        write: None,
        perms: 0o444,
    });

    #[cfg(feature = "container")]
    register_sysctl(SysctlEntry {
        path: "kernel/unprivileged_userns_clone",
        read: unprivileged_userns_clone_read,
        write: Some(unprivileged_userns_clone_write),
        perms: 0o644,
    });

    #[cfg(not(feature = "container"))]
    {
        register_sysctl(SysctlEntry {
            path: "user/max_user_namespaces",
            read: read_zero,
            write: None,
            perms: 0o444,
        });
        register_sysctl(SysctlEntry {
            path: "user/max_pid_namespaces",
            read: read_zero,
            write: None,
            perms: 0o444,
        });
        register_sysctl(SysctlEntry {
            path: "user/max_net_namespaces",
            read: read_zero,
            write: None,
            perms: 0o444,
        });
        register_sysctl(SysctlEntry {
            path: "user/max_mnt_namespaces",
            read: read_zero,
            write: None,
            perms: 0o444,
        });
        register_sysctl(SysctlEntry {
            path: "user/max_ipc_namespaces",
            read: read_zero,
            write: None,
            perms: 0o444,
        });
        register_sysctl(SysctlEntry {
            path: "user/max_uts_namespaces",
            read: read_zero,
            write: None,
            perms: 0o444,
        });
        register_sysctl(SysctlEntry {
            path: "user/max_cgroup_namespaces",
            read: read_zero,
            write: None,
            perms: 0o444,
        });
        register_sysctl(SysctlEntry {
            path: "user/max_time_namespaces",
            read: read_zero,
            write: None,
            perms: 0o444,
        });
    }

    #[cfg(feature = "container")]
    {
        // Linux mode 0644 (UCOUNT_ENTRY), writable by root.
        macro_rules! ucount_entry {
            ($path:literal, $i:literal) => {
                register_sysctl(SysctlEntry {
                    path: $path,
                    read: ucount_read::<$i>,
                    write: Some(ucount_write::<$i>),
                    perms: 0o644,
                })
            };
        }
        ucount_entry!("user/max_user_namespaces", 0);
        ucount_entry!("user/max_pid_namespaces", 1);
        ucount_entry!("user/max_net_namespaces", 2);
        ucount_entry!("user/max_mnt_namespaces", 3);
        ucount_entry!("user/max_ipc_namespaces", 4);
        ucount_entry!("user/max_uts_namespaces", 5);
        ucount_entry!("user/max_cgroup_namespaces", 6);
        // Linux publishes max_time_namespaces with the rest
        // (UCOUNT_TIME_NAMESPACES); the time namespace itself
        // stays honest -EINVAL (#4120 item 1, Daniel call
        // owed), so this limit is stored surface like the
        // others, not a claim timens exists.
        ucount_entry!("user/max_time_namespaces", 7);
    }
}

// ── Tests ─────────────────────────────────────────────────────────

use super::{lookup_registry, ProcNodeSnapshot};
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_cgroups_header_only() -> TestResult {
    register_all();
    let snap = lookup_registry(&["cgroups"]);
    let ok = match snap {
        Some(ProcNodeSnapshot::File(f)) => {
            let b = f.read();
            b.starts_with(b"#subsys_name") && !b[13..].contains(&b'\n'.wrapping_add(1))
                || b == b"#subsys_name\thierarchy\tnum_cgroups\tenabled\n"
        }
        _ => false,
    };
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("/proc/cgroups missing header")
    }
}
kernel_test_in!("filesystem/procfs/stubs", smoke_cgroups_header_only);

#[cfg(not(feature = "container"))]
fn smoke_sys_user_max_user_namespaces_zero() -> TestResult {
    register_all();
    let snap = lookup_registry(&["sys", "user", "max_user_namespaces"]);
    let ok = matches!(snap, Some(ProcNodeSnapshot::File(ref f)) if f.read() == b"0\n");
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("max_user_namespaces did not return '0\\n'")
    }
}
#[cfg(not(feature = "container"))]
kernel_test_in!(
    "filesystem/procfs/stubs",
    smoke_sys_user_max_user_namespaces_zero
);

#[cfg(feature = "container")]
fn smoke_namespace_limits_ucount_defaults() -> TestResult {
    register_all();
    // Default INT_MAX (not the false zero), writable within
    // 0..=INT_MAX, out-of-range writes refused and unchanged.
    let snap = lookup_registry(&["sys", "user", "max_user_namespaces"]);
    let Some(ProcNodeSnapshot::File(f)) = snap else {
        return TestResult::Fail("container build missing max_user_namespaces");
    };
    if f.read() != b"2147483647\n" {
        return TestResult::Fail("ucount default is not INT_MAX");
    }
    if f.write(b"15000\n").is_err() || f.read() != b"15000\n" {
        return TestResult::Fail("ucount write within range refused");
    }
    if f.write(b"-1\n").is_ok() || f.write(b"2147483648\n").is_ok() || f.read() != b"15000\n" {
        return TestResult::Fail("ucount out-of-range write accepted");
    }
    // Restore the default for later tests.
    if f.write(b"2147483647\n").is_err() {
        return TestResult::Fail("ucount restore refused");
    }
    TestResult::Pass
}
#[cfg(feature = "container")]
kernel_test_in!(
    "filesystem/procfs/stubs",
    smoke_namespace_limits_ucount_defaults
);

fn smoke_proc_keys_empty() -> TestResult {
    register_all();
    let snap = lookup_registry(&["keys"]);
    let ok = matches!(snap, Some(ProcNodeSnapshot::File(ref f)) if f.read().is_empty());
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("/proc/keys did not return empty body")
    }
}
kernel_test_in!("filesystem/procfs/stubs", smoke_proc_keys_empty);

fn smoke_sys_kernel_keys_maxkeys_200() -> TestResult {
    register_all();
    let snap = lookup_registry(&["sys", "kernel", "keys", "maxkeys"]);
    let ok = matches!(snap, Some(ProcNodeSnapshot::File(ref f)) if f.read() == b"200\n");
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("maxkeys did not return '200\\n'")
    }
}
kernel_test_in!("filesystem/procfs/stubs", smoke_sys_kernel_keys_maxkeys_200);

fn smoke_proc_key_users_empty() -> TestResult {
    register_all();
    let snap = lookup_registry(&["key-users"]);
    let ok = matches!(snap, Some(ProcNodeSnapshot::File(ref f)) if f.read().is_empty());
    if ok {
        TestResult::Pass
    } else {
        TestResult::Fail("/proc/key-users did not return empty body")
    }
}
kernel_test_in!("filesystem/procfs/stubs", smoke_proc_key_users_empty);

fn smoke_unprivileged_userns_clone() -> TestResult {
    register_all();
    let snap = lookup_registry(&["sys", "kernel", "unprivileged_userns_clone"]);
    let Some(ProcNodeSnapshot::File(f)) = snap else {
        return TestResult::Fail("unprivileged_userns_clone missing");
    };
    #[cfg(feature = "container")]
    {
        if f.read() != b"1\n" {
            return TestResult::Fail("container default is not 1");
        }
        if f.write(b"0\n").is_err() || f.read() != b"0\n" {
            return TestResult::Fail("write 0 refused");
        }
        if f.write(b"2\n").is_ok() || f.write(b"-1\n").is_ok() || f.read() != b"0\n" {
            return TestResult::Fail("out-of-range write accepted");
        }
        if f.write(b"1\n").is_err() {
            return TestResult::Fail("restore refused");
        }
    }
    #[cfg(not(feature = "container"))]
    if f.read() != b"0\n" {
        return TestResult::Fail("non-container value is not 0");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs/stubs", smoke_unprivileged_userns_clone);
