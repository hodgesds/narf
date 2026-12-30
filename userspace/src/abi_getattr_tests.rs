// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: 2026 NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance on a file whose attributes a server has: what
//! stat(2) and its kin ask it for (`vfs_getattr`), what utimensat(2) tells it,
//! and who may set the times under `allow_utime` (`fat_allow_set_time`).

use crate::abi_test_support::*;
use crate::fd;
use alloc::boxed::Box;
use narf_filesystem::{
    FileOps, FsError, FsFuture, NewTimes, Stat, StatSync, WallNs, STATX_ATIME, STATX_BASIC_STATS,
};
use narf_lib::sync::IrqSafeSpinLock;

const AT_EMPTY_PATH: u64 = 0x1000;
const AT_STATX_FORCE_SYNC: u64 = 0x2000;
const AT_STATX_DONT_SYNC: u64 = 0x4000;
const UTIME_NOW: i64 = 0x3FFF_FFFF;
const UTIME_OMIT: i64 = 0x3FFF_FFFE;

type Outcome = Result<(), &'static str>;

#[derive(Default)]
struct Seen {
    /// The last question, and how often the server got it.
    asked: Option<(u32, StatSync)>,
    fetched: u64,
    times: NewTimes,
}

/// A file of root that is as long as it was fetched often.
struct Served {
    seen: IrqSafeSpinLock<Seen>,
    fails: Option<FsError>,
    allow_utime: u16,
}

impl FileOps for Served {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Ok(0) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Ok(buf.len()) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: self.seen.lock().fetched,
            blocks: 0,
            mode: narf_filesystem::Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }
    fn attrs_due(&self, mask: u32, sync: StatSync) -> bool {
        self.seen.lock().asked = Some((mask, sync));
        mask != 0 && sync != StatSync::Dont
    }
    fn refresh_attrs<'a>(&'a self) -> FsFuture<'a, ()> {
        Box::pin(async {
            if let Some(error) = self.fails {
                return Err(error);
            }
            self.seen.lock().fetched += 1;
            Ok(())
        })
    }
    fn set_new_times<'a>(&'a self, times: NewTimes) -> FsFuture<'a, ()> {
        Box::pin(async move {
            self.seen.lock().times = times;
            Ok(())
        })
    }
    fn allow_utime(&self) -> u16 {
        self.allow_utime
    }
    fn seek_end<'a>(&'a self) -> FsFuture<'a, u64> {
        Box::pin(async { self.fails.map_or(Ok(77), Err) })
    }
}

/// `body` with the file open.
fn with_served(
    fails: Option<FsError>,
    allow_utime: u16,
    body: impl FnOnce(u64, &Served) -> Outcome,
) -> Outcome {
    let file = narf_lib::tcb_arena::TcbArc::new(Served {
        seen: IrqSafeSpinLock::new(Seen::default()),
        fails,
        allow_utime,
    });
    let entry = fd::FdEntry {
        ops: file.clone(),
        offset: 0,
        flags: 0,
        status_flags: fd::O_RDWR,
    };
    let fd = u64::from(fd::install(FAKE_TASK, entry).ok_or("no descriptor")?);
    let outcome = body(fd, &file);
    let _ = call(Syscall::Close.raw(), a0(fd));
    outcome
}

fn fstat(fd: u64) -> (Option<i64>, u64) {
    let mut sb = [0u8; STAT_SIZE];
    let done = call(Syscall::Fstat.raw(), a1(fd, sb.as_mut_ptr() as u64));
    let size = sb[48..56].try_into().map_or(0, u64::from_ne_bytes);
    (done, size)
}

fn statx(fd: u64, flags: u64, mask: u32) -> (Option<i64>, u64) {
    let mut stx = [0u8; 256];
    let flags = flags | AT_EMPTY_PATH;
    let args = a4(fd, at(c""), flags, u64::from(mask), stx.as_mut_ptr() as u64);
    let done = call(Syscall::Statx.raw(), args);
    let size = stx[40..48].try_into().map_or(0, u64::from_ne_bytes);
    (done, size)
}

fn at(path: &core::ffi::CStr) -> u64 {
    path.as_ptr() as u64
}

fn utimensat(fd: u64, times: &[[i64; 2]; 2]) -> Option<i64> {
    call(
        Syscall::Utimensat.raw(),
        a3(fd, 0, times.as_ptr() as u64, 0),
    )
}

/// Each stat asks for what it shows, and only `AT_STATX_DONT_SYNC` takes what is
/// there. When the server cannot be asked, that is the answer.
fn smoke_abi_getattr_asks_the_server() -> TestResult {
    with_setup(|| {
        with_served(None, 0, |fd, file| {
            const SEEK_END: u64 = 2;
            let asked = || file.seen.lock().asked;
            if call(Syscall::Lseek.raw(), a2(fd, 0, SEEK_END)) != Some(77) {
                return Err("SEEK_END did not ask where the end is");
            }
            if fstat(fd) != (Some(0), 1) || asked() != Some((STATX_BASIC_STATS, StatSync::AsStat)) {
                return Err("fstat does not show what the server has now");
            }
            if statx(fd, 0, STATX_ATIME) != (Some(0), 2)
                || asked() != Some((STATX_ATIME, StatSync::AsStat))
            {
                return Err("statx asks for something else than its mask");
            }
            if statx(fd, AT_STATX_DONT_SYNC, STATX_BASIC_STATS) != (Some(0), 2)
                || asked() != Some((STATX_BASIC_STATS, StatSync::Dont))
            {
                return Err("AT_STATX_DONT_SYNC asked the server");
            }
            if statx(fd, AT_STATX_FORCE_SYNC, STATX_BASIC_STATS) != (Some(0), 3)
                || asked() != Some((STATX_BASIC_STATS, StatSync::Force))
            {
                return Err("AT_STATX_FORCE_SYNC did not ask the server");
            }
            Ok(())
        })?;
        // ENOSYS is none that a lookup would give, so by the path too it is
        // the answer.
        for (error, errno) in [
            (FsError::NotConnected, ENOTCONN),
            (FsError::NotImplemented, ENOSYS),
        ] {
            with_served(Some(error), 0, |fd, _| {
                let path = alloc::format!("/proc/self/fd/{fd}\0");
                let mut sb = [0u8; STAT_SIZE];
                let by_path = call(
                    Syscall::Newfstatat.raw(),
                    a3(AT_FDCWD, path.as_ptr() as u64, sb.as_mut_ptr() as u64, 0),
                );
                if fstat(fd).0 != Some(errno)
                    || statx(fd, 0, STATX_BASIC_STATS).0 != Some(errno)
                    || by_path != Some(errno)
                {
                    return Err("a stat hides the error of the server");
                }
                Ok(())
            })?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_getattr_asks_the_server);

/// `vfs_utimes`: which times are the current one, which the caller's, and which
/// stay, reaches the filesystem.
fn smoke_abi_getattr_utimensat_says_which_time_is_now() -> TestResult {
    const SEC: WallNs = 1_000_000_000;
    with_setup(|| {
        with_served(None, 0, |fd, file| {
            let mut last = None;
            let mut set = |times: &[[i64; 2]; 2]| {
                let done = utimensat(fd, times);
                last = Some(file.seen.lock().times);
                (done == Some(0)).then_some(last?)
            };
            let times = set(&[[-1, 5], [7, UTIME_OMIT]]).ok_or("utimensat failed")?;
            if times.atime_ns != Some(5 - SEC)
                || times.mtime_ns.is_some()
                || times.atime_now
                || times.mtime_now
            {
                return Err("a time that was set became another");
            }
            let times = set(&[[0, UTIME_NOW], [7, 1]]).ok_or("utimensat failed")?;
            if !times.atime_now || times.mtime_now || times.mtime_ns != Some(7 * SEC + 1) {
                return Err("UTIME_NOW did not reach the filesystem");
            }
            let times = set(&[[0, UTIME_NOW], [0, UTIME_NOW]]).ok_or("utimensat failed")?;
            if !(times.atime_now && times.mtime_now) || times.atime_ns != times.mtime_ns {
                return Err("a touch did not reach the filesystem as one");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_getattr_utimensat_says_which_time_is_now
);

/// `fat_allow_set_time`: the bit for others, or with the group of the file the
/// one for that.
fn smoke_abi_getattr_allow_utime() -> TestResult {
    with_setup(|| {
        let groups = [0u32];
        for (allow_utime, group, want) in [
            (0, false, EPERM),
            (0, true, EPERM),
            (0o002, false, 0),
            (0o002, true, EPERM),
            (0o020, false, EPERM),
            (0o020, true, 0),
            (0o022, true, 0),
        ] {
            let outcome = with_served(None, allow_utime, |fd, _| {
                let args = a1(u64::from(group), groups.as_ptr() as u64);
                let ids = a2(1000, 1000, 1000);
                if call(Syscall::Setgroups.raw(), args) != Some(0)
                    || call(Syscall::Setresgid.raw(), ids) != Some(0)
                    || call(Syscall::Setresuid.raw(), ids) != Some(0)
                {
                    return Err("could not become uid 1000");
                }
                if utimensat(fd, &[[1, 0], [1, 0]]) != Some(want) {
                    return Err("allow_utime let the wrong ones set times");
                }
                Ok(())
            });
            crate::handlers::__test_uidgid_reset();
            crate::handlers::__test_caps_reset();
            outcome?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_getattr_allow_utime);
