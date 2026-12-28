// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/rtc0` (+ `/dev/rtc` symlink) — Linux real-time-clock char device.
//!
//! Linux ref: `drivers/rtc/rtc-cmos.c` + `drivers/rtc/dev.c` (the RTC
//! chardev ioctl surface) and `include/uapi/linux/rtc.h` (`struct
//! rtc_time` + `RTC_RD_TIME`/`RTC_SET_TIME`/`RTC_UIE_ON`/`RTC_UIE_OFF`).
//!
//! Consumers: `hwclock` / `busybox hwclock` (`RTC_RD_TIME` for
//! `--show`), systemd-timesyncd, util-linux. `hwclock --show` opens
//! `/dev/rtc0`, issues `ioctl(fd, RTC_RD_TIME, &rtc_time)`, and prints
//! the broken-down UTC time; that is the critical path here.
//!
//! ## `struct rtc_time` ABI
//!
//! `struct rtc_time` is nine `int`s laid out identically to `struct tm`
//! but with fixed-width `int` fields — 36 bytes total. The `RTC_RD_TIME`
//! / `RTC_SET_TIME` ioctls exchange exactly this 36-byte image; we copy
//! precisely [`RTC_TIME_LEN`] bytes to/from user memory, mirroring the
//! termios kernel-vs-libc size trap fixed for TCGETS/TCSETS (writing a
//! larger struct than the kernel ABI overran the caller's buffer).
//!
//! ## Time source
//!
//! `RTC_RD_TIME` reports the RTC hardware's own time (the wall clock
//! when no RTC hardware is registered) converted to broken-down form via
//! the Howard Hinnant civil-from-days algorithm. `RTC_SET_TIME` writes
//! the hardware clock and does not step the system clock, as in Linux;
//! with no hardware it fails with EINVAL. Both live in
//! [`crate::rtc_class`].
//!
//! ## Alarms and interrupts
//!
//! The ioctl table, the exclusive open, the event `read()` and `poll()`
//! live in [`crate::rtc_class`], the port of the Linux RTC class core;
//! this module is the device node and the `struct rtc_time` codec.
//!
//! ## Device number
//!
//! Char major 254 / minor 0 — the conventional dynamic RTC misc number,
//! matching the `dev` attr this module publishes under
//! `/sys/class/rtc/rtc0/`.

use narf_lib::tcb_arena::TcbArc;
use alloc::boxed::Box;
use alloc::sync::Arc;
use narf_lib::sync::IrqSafeSpinLock;

use crate::{FileOps, FileType, FsError, FsFuture, IoctlContext, Mode, Stat};

/// Conventional RTC char device numbers (`/dev/rtc0`).
/// Linux ref: `Documentation/admin-guide/devices.txt` (misc RTC).
pub const RTC_MAJOR: u32 = 254;
/// Minor number for `rtc0`.
pub const RTC_MINOR: u32 = 0;

// Ownership belongs to the devtmpfs inode, not a particular open. Each
// lookup constructs a fresh DevRtc, so udev's changes must be shared.
#[derive(Clone, Copy)]
struct RtcNodeMetadata {
    uid: u32,
    gid: u32,
    perms: u16,
}

static RTC_NODE_METADATA: IrqSafeSpinLock<RtcNodeMetadata> =
    IrqSafeSpinLock::new(RtcNodeMetadata {
        uid: 0,
        gid: 0,
        perms: 0o644,
    });

// ── `struct rtc_time` (uapi/linux/rtc.h) ──────────────────────────────
//
// struct rtc_time {
//     int tm_sec;   int tm_min;  int tm_hour;
//     int tm_mday;  int tm_mon;  int tm_year;
//     int tm_wday;  int tm_yday; int tm_isdst;
// };
//
// Same layout as `struct tm` but with `int` (i32) fields. `tm_mon` is
// 0..=11 and `tm_year` is years-since-1900, exactly like `struct tm`.

/// Wire size of `struct rtc_time`: nine `c_int` = 36 bytes. The
/// `RTC_RD_TIME`/`RTC_SET_TIME` ioctls exchange exactly this many bytes.
pub const RTC_TIME_LEN: usize = 36;

/// In-kernel image of `struct rtc_time`. `#[repr(C)]` with nine `i32`
/// fields ⇒ exactly [`RTC_TIME_LEN`] (36) bytes, no padding.
#[repr(C)]
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq)]
pub struct RtcTime {
    pub tm_sec: i32,
    pub tm_min: i32,
    pub tm_hour: i32,
    /// Day of month, 1..=31.
    pub tm_mday: i32,
    /// Month, **0..=11** (January = 0).
    pub tm_mon: i32,
    /// Year **since 1900** (2026 ⇒ 126).
    pub tm_year: i32,
    /// Day of week, 0..=6 (Sunday = 0).
    pub tm_wday: i32,
    /// Day of year, 0..=365.
    pub tm_yday: i32,
    pub tm_isdst: i32,
}

// Compile-time proof the wire size matches the ABI.
const _: () = assert!(core::mem::size_of::<RtcTime>() == RTC_TIME_LEN);

// ── ioctl request codes (uapi/linux/rtc.h) ────────────────────────────
//
// Encoded via _IOR('p', N, struct rtc_time) / _IO('p', N):
//   RTC_RD_TIME  = _IOR('p', 0x09, struct rtc_time) = 0x80247009
//   RTC_SET_TIME = _IOW('p', 0x0a, struct rtc_time) = 0x4024700a
//   RTC_UIE_ON   = _IO('p', 0x03)                    = 0x00007003
//   RTC_UIE_OFF  = _IO('p', 0x04)                    = 0x00007004

/// `ioctl(fd, RTC_RD_TIME, &rtc_time)` — read current RTC time. Kernel
/// writes a `struct rtc_time`. This is the `hwclock --show` path.
pub const RTC_RD_TIME: u32 = 0x8024_7009;
/// `ioctl(fd, RTC_SET_TIME, &rtc_time)` — set RTC time. Kernel reads a
/// `struct rtc_time`. Validated, then ignored (returns 0).
pub const RTC_SET_TIME: u32 = 0x4024_700a;
/// `ioctl(fd, RTC_UIE_ON, 0)` — enable the once-a-second update
/// interrupt (`read()` then returns `RTC_UF` events).
pub const RTC_UIE_ON: u32 = 0x0000_7003;
/// `ioctl(fd, RTC_UIE_OFF, 0)` — disable the update interrupt.
pub const RTC_UIE_OFF: u32 = 0x0000_7004;

// ── epoch → broken-down UTC ───────────────────────────────────────────
//
// Howard Hinnant's civil-from-days algorithm
// (https://howardhinnant.github.io/date_algorithms.html) — the
// canonical table-free conversion between days-since-epoch and
// (year, month, day). Mirrors `narf-libc`'s `gmtime_r`
// (narf-libc/src/time.rs); reproduced here so the FS layer has no
// dependency on the libc crate. Proven correct for the whole signed
// day range.

/// Inverse civil calendar: days-since-Unix-epoch → `(year, month 1..=12,
/// day 1..=31)`.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + i64::from(m <= 2), m as u32, d as u32)
}

/// Days from civil `(y, m, d)` to the Unix epoch. Used only to compute
/// `tm_yday`. Hinnant's algorithm.
fn days_from_civil(mut y: i64, m: u32, d: u32) -> i64 {
    y -= i64::from(m <= 2);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) as u64 + 2) / 5 + d as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe as i64 - 719_468
}

/// Convert a UNIX timestamp (seconds since 1970-01-01 UTC) to a
/// broken-down [`RtcTime`] in UTC, with `tm_mon` 0-based and `tm_year`
/// years-since-1900 (matching the Linux RTC ABI). `div_euclid`/
/// `rem_euclid` keep pre-epoch (negative) timestamps correct.
pub fn rtc_time_from_unix(secs: i64) -> RtcTime {
    let days = secs.div_euclid(86_400);
    let tod = secs.rem_euclid(86_400);
    let (y, m, d) = civil_from_days(days);
    // tm_wday: 1970-01-01 was a Thursday (= 4). Euclid remainder gives a
    // non-negative 0..=6 with Sunday = 0.
    let wday = (((days % 7) + 4).rem_euclid(7)) as i32;
    // tm_yday: whole days since Jan 1 of this year.
    let jan1 = days_from_civil(y, 1, 1);
    let yday = (days - jan1) as i32;
    RtcTime {
        tm_sec: (tod % 60) as i32,
        tm_min: ((tod % 3600) / 60) as i32,
        tm_hour: (tod / 3600) as i32,
        tm_mday: d as i32,
        tm_mon: m as i32 - 1,
        tm_year: (y - 1900) as i32,
        tm_wday: wday,
        tm_yday: yday,
        tm_isdst: 0,
    }
}

/// The RTC's current time as broken-down form: the hardware clock via
/// [`crate::rtc_class::read_time`] (Linux's sysfs `date` / `time` /
/// `since_epoch` all read the RTC), the wall clock when there is no
/// hardware or its read fails (the sysfs show functions cannot return
/// the errno Linux would).
fn now_rtc_time() -> RtcTime {
    rtc_time_from_unix(now_rtc_secs())
}

/// [`now_rtc_time`] in seconds.
fn now_rtc_secs() -> i64 {
    crate::rtc_class::read_time().unwrap_or_else(|_| narf_time::wall::now_wall().secs)
}

// ── /dev/rtc0 device node ─────────────────────────────────────────────

/// `/dev/rtc0` — the RTC char device. All state lives in the global
/// wall clock, so this is a zero-sized handle.
///
/// Linux ref: `drivers/rtc/dev.c::rtc_dev_ioctl`.
#[derive(Debug)]
pub struct DevRtc;

impl FileOps for DevRtc {
    /// `rtc_dev_read`: the pending interrupt word (see
    /// [`crate::rtc_class::read_event`]). An `open()` gets a per-open
    /// [`crate::rtc_class::RtcFile`]; this serves only callers that read
    /// the node directly.
    fn read<'a>(&'a self, _offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            let r = crate::rtc_class::read_event(buf);
            Box::pin(async move { r })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = { Box::pin(async move { Err(FsError::Unsupported) }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: RTC_NODE_METADATA.lock().perms,
            },
            mtime_cycles: 0,
        }
    }

    fn owners(&self) -> (u32, u32) {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let metadata = RTC_NODE_METADATA.lock();
        (metadata.uid, metadata.gid)
    }

    fn set_owners<'a>(&'a self, uid: u32, gid: u32) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            let mut metadata = RTC_NODE_METADATA.lock();
            metadata.uid = uid;
            metadata.gid = gid;
            Box::pin(async { Ok(()) })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn set_perms<'a>(&'a self, perms: u16) -> FsFuture<'a, ()> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = {
            RTC_NODE_METADATA.lock().perms = perms & 0o7777;
            Box::pin(async { Ok(()) })
        };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }

    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        crate::devfs::linux_makedev(254, 0)
    }

    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }

    /// `rtc_dev_open`: the exclusive per-open file (EBUSY while another
    /// open holds `/dev/rtc0`), which carries the event `read`, `poll` and
    /// the release that stops the update and periodic interrupts.
    fn open_instance_checked(&self, _write: bool) -> Result<Option<TcbArc<dyn FileOps>>, FsError> {
        let file: TcbArc<dyn FileOps> = crate::rtc_class::open(TcbArc::new(DevRtc))?;
        Ok(Some(file))
    }

    /// `rtc_dev_ioctl` (`crate::rtc_class::ioctl`).
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        ctx: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        crate::rtc_class::node_ioctl(cmd, arg, ctx)
    }
}

/// `/dev/rtc<N>` for a registered secondary RTC (#4115): RD/SET_TIME
/// against that hardware, rdev 254:<N>. Alarm/IRQ ioctls are ENOTTY
/// until per-device state exists; reads have no event queue yet.
#[derive(Debug)]
pub struct DevRtcSecondary {
    /// Allocated RTC id (>= 1).
    pub id: u32,
}

impl FileOps for DevRtcSecondary {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = { Box::pin(async { Err(FsError::Unsupported) }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        let __inner = { Box::pin(async { Err(FsError::Unsupported) }) };
        crate::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_3, __inner)
    }
    fn stat(&self) -> Stat {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o644,
            },
            mtime_cycles: 0,
        }
    }
    fn rdev(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        crate::devfs::linux_makedev(RTC_MAJOR, self.id)
    }
    fn ino(&self) -> u64 {
        let _instance_scope = crate::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_3);
        0xd001_0000_0000_0000 | self.rdev().wrapping_add(1)
    }
    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_3
    }
    fn ioctl_user<'a>(
        &'a self,
        cmd: u32,
        arg: u64,
        ctx: &'a dyn IoctlContext,
    ) -> FsFuture<'a, u64> {
        crate::rtc_class::secondary_node_ioctl(self.id, cmd, arg, ctx)
    }
}

/// Parse a `rtc<N>` devfs name to a registered secondary id.
pub fn secondary_rtc_id(name: &str) -> Option<u32> {
    let id: u32 = name.strip_prefix("rtc")?.parse().ok()?;
    (id >= 1 && crate::rtc_class::secondary_rtc_ids().contains(&id)).then_some(id)
}

/// Format the current wall-clock as `YYYY-MM-DD` for the sysfs `date`
/// attr. Public so `sysfs::populate_rtc_class` can render it.
/// Linux ref: `drivers/rtc/sysfs.c::date_show`.
pub fn sysfs_date_string() -> alloc::string::String {
    let t = now_rtc_time();
    alloc::format!(
        "{:04}-{:02}-{:02}\n",
        t.tm_year + 1900,
        t.tm_mon + 1,
        t.tm_mday
    )
}

/// Format the RTC's current time as `HH:MM:SS` for the sysfs `time`
/// attr. Linux ref: `drivers/rtc/sysfs.c::time_show`.
pub fn sysfs_time_string() -> alloc::string::String {
    let t = now_rtc_time();
    alloc::format!("{:02}:{:02}:{:02}\n", t.tm_hour, t.tm_min, t.tm_sec)
}

/// UNIX-seconds string for the sysfs `since_epoch` attr.
/// Linux ref: `drivers/rtc/sysfs.c::since_epoch_show`.
pub fn sysfs_since_epoch_string() -> alloc::string::String {
    alloc::format!("{}\n", now_rtc_secs())
}

// ── Tests ─────────────────────────────────────────────────────────────

mod tests {
    use super::*;
    use crate::FsInstance;
    use narf_kernel_test::{kernel_test_in, TestResult};

    fn rtc_udev_metadata_survives_lookup() -> TestResult {
        let before = *RTC_NODE_METADATA.lock();
        let first = crate::devfs::DevFs::new().root().lookup("rtc0");
        let result = (|| {
            let Some(first) = first else {
                return TestResult::Fail("rtc0 lookup failed");
            };
            if narf_scheduler::block_on(first.set_owners(0, 994)).is_err()
                || narf_scheduler::block_on(first.set_perms(0o20660)).is_err()
            {
                return TestResult::Fail("udev RTC metadata update failed");
            }
            let Some(next) = crate::devfs::DevFs::new().root().lookup("rtc0") else {
                return TestResult::Fail("RTC metadata update removed rtc0");
            };
            if next.owners() != (0, 994)
                || next.stat().mode.perms != 0o660
                || next.stat().mode.file_type != FileType::Special
                || next.ino() != first.ino()
                || next.rdev() != first.rdev()
            {
                return TestResult::Fail("RTC inode metadata did not persist across lookup");
            }
            TestResult::Pass
        })();
        *RTC_NODE_METADATA.lock() = before;
        result
    }
    kernel_test_in!("filesystem/devfs_rtc", rtc_udev_metadata_survives_lookup);

    /// 2026-07-19 12:34:56 UTC = 1_784_464_496. Exercises the 0-based
    /// month, since-1900 year, and a Sunday wday.
    fn rtc_civil_known_2026() -> TestResult {
        let t = rtc_time_from_unix(1_784_464_496);
        if t.tm_year != 126 {
            return TestResult::Fail("tm_year (since 1900) mismatch");
        }
        if t.tm_mon != 6 {
            return TestResult::Fail("tm_mon (0-based July=6) mismatch");
        }
        if t.tm_mday != 19 {
            return TestResult::Fail("tm_mday mismatch");
        }
        if t.tm_hour != 12 || t.tm_min != 34 || t.tm_sec != 56 {
            return TestResult::Fail("HH:MM:SS mismatch");
        }
        // 2026-07-19 is a Sunday (tm_wday 0).
        if t.tm_wday != 0 {
            return TestResult::Fail("tm_wday (Sunday=0) mismatch");
        }
        TestResult::Pass
    }

    kernel_test_in!("filesystem", rtc_civil_known_2026);

    /// The Unix epoch itself: 1970-01-01 00:00:00 UTC = Thursday.
    fn rtc_civil_epoch() -> TestResult {
        let t = rtc_time_from_unix(0);
        if t.tm_year != 70
            || t.tm_mon != 0
            || t.tm_mday != 1
            || t.tm_hour != 0
            || t.tm_min != 0
            || t.tm_sec != 0
        {
            return TestResult::Fail("epoch broken-down fields mismatch");
        }
        // 1970-01-01 was a Thursday (tm_wday 4), yday 0.
        if t.tm_wday != 4 {
            return TestResult::Fail("epoch tm_wday (Thursday=4) mismatch");
        }
        if t.tm_yday != 0 {
            return TestResult::Fail("epoch tm_yday mismatch");
        }
        TestResult::Pass
    }

    kernel_test_in!("filesystem", rtc_civil_epoch);

    /// A leap-year boundary: 2000-02-29 00:00:00 UTC = 951_782_400.
    /// Catches an off-by-one in the century leap-day handling.
    fn rtc_civil_leap_day_2000() -> TestResult {
        let t = rtc_time_from_unix(951_782_400);
        if t.tm_year != 100 {
            return TestResult::Fail("leap-day tm_year mismatch");
        }
        if t.tm_mon != 1 {
            return TestResult::Fail("leap-day tm_mon (Feb=1) mismatch");
        }
        if t.tm_mday != 29 {
            return TestResult::Fail("leap-day tm_mday (29) mismatch");
        }
        TestResult::Pass
    }

    kernel_test_in!("filesystem", rtc_civil_leap_day_2000);

    /// `struct rtc_time` must be exactly 36 bytes (nine `c_int`), the
    /// wire size the ioctls copy. A regression here is the termios-style
    /// buffer-overrun trap.
    fn rtc_time_wire_size() -> TestResult {
        if core::mem::size_of::<RtcTime>() != RTC_TIME_LEN || RTC_TIME_LEN != 36 {
            return TestResult::Fail("RtcTime size != 36 bytes");
        }
        TestResult::Pass
    }

    kernel_test_in!("filesystem", rtc_time_wire_size);
}
