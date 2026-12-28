// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Directory Entry structures.
//!
//! Based on Microsoft FAT Gen1 Specification (v1.03), pages 23-33.
//! URL: https://download.microsoft.com/download/7/0/3/70320475-7281-420b-8594-531a7bc86e42/fatgen103.pdf

#[cfg(feature = "builtin")]
use narf_filesystem::{wall_ns_split, WallNs};

use super::FatVersion;

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct DirEntry {
    pub name: [u8; 11],
    pub attr: u8,
    pub nt_res: u8,
    pub crt_time_tehnth: u8,
    pub crt_time: u16,
    pub crt_date: u16,
    pub lst_acc_date: u16,
    pub fst_clus_hi: u16,
    pub wrt_time: u16,
    pub wrt_date: u16,
    pub fst_clus_lo: u16,
    pub file_size: u32,
}

pub mod attr {
    pub const READ_ONLY: u8 = 0x01;
    pub const HIDDEN: u8 = 0x02;
    pub const SYSTEM: u8 = 0x04;
    pub const VOLUME_ID: u8 = 0x08;
    pub const DIRECTORY: u8 = 0x10;
    pub const ARCHIVE: u8 = 0x20;
    pub const LONG_NAME: u8 = READ_ONLY | HIDDEN | SYSTEM | VOLUME_ID;
}

#[repr(C, packed)]
#[derive(Debug, Copy, Clone)]
pub struct LfnEntry {
    pub ord: u8,
    pub name1: [u16; 5],
    pub attr: u8,
    pub type_res: u8,
    pub chksum: u8,
    pub name2: [u16; 6],
    pub fst_clus_lo: u16, // Must be 0
    pub name3: [u16; 2],
}

impl DirEntry {
    pub fn is_free(&self) -> bool {
        self.name[0] == 0xE5
    }

    pub fn is_end(&self) -> bool {
        self.name[0] == 0x00
    }

    pub fn is_directory(&self) -> bool {
        (self.attr & attr::DIRECTORY) != 0
    }

    pub fn is_lfn(&self) -> bool {
        self.attr == attr::LONG_NAME
    }

    /// `fat_get_start`: the high half is a cluster number's only on FAT32.
    /// Elsewhere OS/2 and Windows NT keep an extended-attribute handle there.
    pub fn first_cluster(&self, version: FatVersion) -> u32 {
        let low = u32::from(self.fst_clus_lo);
        match version {
            FatVersion::Fat32 => (u32::from(self.fst_clus_hi) << 16) | low,
            FatVersion::Fat12 | FatVersion::Fat16 => low,
        }
    }
}

pub const LFN_ENTRY_LAST_MASK: u8 = 0x40;

/// Cumulative days before each month (index = month 1..12; 0 and 13..15
/// are 0), Linux `fs/fat/misc.c::days_in_year`.
const DAYS_IN_YEAR: [i64; 16] = [
    0, 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334, 0, 0, 0,
];
const SECS_PER_MIN: i64 = 60;
const SECS_PER_HOUR: i64 = 60 * 60;
const SECS_PER_DAY: i64 = SECS_PER_HOUR * 24;
/// Days from 1970-01-01 to 1980-01-01 (`DAYS_DELTA`).
const DAYS_DELTA: i64 = 365 * 10 + 2;
/// Year field value of 2100 (`YEAR_2100`), which is not a leap year.
const YEAR_2100: i64 = 120;

/// MS-DOS date (bits 0-4 day, 5-8 month, 9-15 years since 1980) and time
/// (bits 0-4 two-second units, 5-10 minutes, 11-15 hours), plus the
/// optional 10 ms create-time byte, to wall-clock nanoseconds since the
/// epoch. Exactly Linux's `fat_time_fat2unix`: month 0 reads as January,
/// day 0 as the 1st, out-of-range fields are not rejected, and
/// `tz_offset_secs` (`fat_tz_offset`) is ADDED to the local time the
/// fields hold. A result before the epoch (only reachable through a
/// negative offset on 1980-01-01) clamps to 0, the stat layer's floor.
pub fn fat_time_to_unix_ns(time: u16, date: u16, time_cs: u8, tz_offset_secs: i64) -> u64 {
    let year = i64::from(date >> 9);
    let month = core::cmp::max(1, (date >> 5) & 0xf) as usize;
    let day = i64::from(core::cmp::max(1, date & 0x1f)) - 1;

    let mut leap_day = (year + 3) / 4;
    if year > YEAR_2100 {
        // 2100 isn't a leap year.
        leap_day -= 1;
    }
    let is_leap = (year & 3) == 0 && year != YEAR_2100;
    if is_leap && month > 2 {
        leap_day += 1;
    }

    let mut second = i64::from(time & 0x1f) << 1;
    second += i64::from((time >> 5) & 0x3f) * SECS_PER_MIN;
    second += i64::from(time >> 11) * SECS_PER_HOUR;
    second += (year * 365 + leap_day + DAYS_IN_YEAR[month] + day + DAYS_DELTA) * SECS_PER_DAY;
    second += tz_offset_secs;

    let (sec, nsec) = if time_cs != 0 {
        (
            second + i64::from(time_cs / 100),
            u64::from(time_cs % 100) * 10_000_000,
        )
    } else {
        (second, 0)
    };
    if sec < 0 {
        return 0;
    }
    sec as u64 * 1_000_000_000 + nsec
}

/// Year since 1980, month (1..=12) and day of the month (1..=31) of the day
/// `days` after 1980-01-01, up to the end of 2107.
#[cfg(feature = "builtin")]
fn date_of(mut days: i64) -> (u16, u16, u16) {
    let is_leap = |year: i64| year & 3 == 0 && year != YEAR_2100;
    let mut year = 0;
    while days >= 365 + i64::from(is_leap(year)) {
        days -= 365 + i64::from(is_leap(year));
        year += 1;
    }
    let mut month = 12;
    let before = |month: usize| DAYS_IN_YEAR[month] + i64::from(month > 2 && is_leap(year));
    while days < before(month) {
        month -= 1;
    }
    (year as u16, month as u16, (days - before(month) + 1) as u16)
}

/// Linux `fat_time_unix2fat`: a wall-clock time as the time, the date and the
/// 10 ms byte of a directory entry. What comes before 1980 or after 2107 in
/// local time is the first or the last time there is.
#[cfg(feature = "builtin")]
pub fn fat_time_from_unix(ns: WallNs, tz_offset_secs: i64) -> (u16, u16, u8) {
    let (secs, nanos) = wall_ns_split(ns);
    let local = secs.saturating_sub(tz_offset_secs);
    let days = local.div_euclid(SECS_PER_DAY) - DAYS_DELTA;
    let second = local.rem_euclid(SECS_PER_DAY);
    if days < 0 {
        return (0, (1 << 5) | 1, 0);
    }
    // 2107-12-31.
    const LAST_DAY: i64 = 127 * 365 + 32 - 1 + 334 + 30;
    if days > LAST_DAY {
        return (
            (23 << 11) | (59 << 5) | 29,
            (127 << 9) | (12 << 5) | 31,
            199,
        );
    }
    let (year, month, day) = date_of(days);
    let hour = (second / SECS_PER_HOUR) as u16;
    let minute = (second % SECS_PER_HOUR / SECS_PER_MIN) as u16;
    let time = (hour << 11) | (minute << 5) | ((second % SECS_PER_MIN) >> 1) as u16;
    let date = (year << 9) | (month << 5) | day;
    (
        time,
        date,
        (secs & 1) as u8 * 100 + (nanos / 10_000_000) as u8,
    )
}

/// A FAT inode's times as Linux's `fat_fill_inode` builds them for vfat
/// (NARF's driver always handles long names, so it is vfat): mtime from
/// the write date/time with NO 10 ms field (that byte belongs to the
/// creation time), ctime = mtime (they share one on-disk field), atime =
/// the access DATE at local midnight. Nanoseconds since the epoch.
#[derive(Debug, Copy, Clone, Default, PartialEq, Eq)]
pub struct FatTimes {
    pub atime_ns: u64,
    pub mtime_ns: u64,
}

impl FatTimes {
    pub fn from_entry(entry: &DirEntry, tz_offset_secs: i64) -> Self {
        let (wrt_time, wrt_date, acc_date) = (entry.wrt_time, entry.wrt_date, entry.lst_acc_date);
        Self {
            atime_ns: fat_time_to_unix_ns(0, acc_date, 0, tz_offset_secs),
            mtime_ns: fat_time_to_unix_ns(wrt_time, wrt_date, 0, tz_offset_secs),
        }
    }
}

#[cfg(feature = "builtin")]
impl FatTimes {
    /// The access time that an inode gets for `ns`: what the access date holds
    /// of it, the day in local time (`fat_truncate_atime`), of those that there
    /// are (`timestamp_truncate`).
    pub fn atime_of(ns: WallNs, tz_offset_secs: i64) -> u64 {
        let (_, date, _) = fat_time_from_unix(ns, tz_offset_secs);
        fat_time_to_unix_ns(0, date, 0, tz_offset_secs)
    }

    /// Its modification time, to two seconds (`fat_truncate_mtime`).
    pub fn mtime_of(ns: WallNs, tz_offset_secs: i64) -> u64 {
        let (time, date, _) = fat_time_from_unix(ns, tz_offset_secs);
        fat_time_to_unix_ns(time, date, 0, tz_offset_secs)
    }

    /// Put them into a directory entry (`__fat_write_inode`).
    pub fn store(&self, entry: &mut DirEntry, tz_offset_secs: i64) {
        let (_, acc_date, _) = fat_time_from_unix(self.atime_ns.into(), tz_offset_secs);
        let (wrt_time, wrt_date, _) = fat_time_from_unix(self.mtime_ns.into(), tz_offset_secs);
        entry.lst_acc_date = acc_date;
        entry.wrt_time = wrt_time;
        entry.wrt_date = wrt_date;
    }
}

#[cfg(feature = "builtin")]
impl DirEntry {
    /// An entry made at `now`, with no name, size or clusters yet
    /// (`vfat_build_slots`).
    pub fn made_at(attr: u8, now: WallNs, tz_offset_secs: i64) -> Self {
        let (time, date, time_cs) = fat_time_from_unix(now, tz_offset_secs);
        Self {
            name: [b' '; 11],
            attr,
            nt_res: 0,
            crt_time_tehnth: time_cs,
            crt_time: time,
            crt_date: date,
            lst_acc_date: date,
            fst_clus_hi: 0,
            wrt_time: time,
            wrt_date: date,
            fst_clus_lo: 0,
            file_size: 0,
        }
    }
}

pub fn calculate_checksum(name: &[u8; 11]) -> u8 {
    let mut sum: u8 = 0;
    for &b in name {
        sum = (((sum & 1) << 7) as u16 + (sum >> 1) as u16 + b as u16) as u8;
    }
    sum
}

impl LfnEntry {
    pub fn extract_name(&self, out: &mut [u16]) -> usize {
        let mut count = 0;
        let name1 = self.name1;
        for &c in &name1 {
            if c == 0 || c == 0xFFFF {
                return count;
            }
            out[count] = c;
            count += 1;
        }
        let name2 = self.name2;
        for &c in &name2 {
            if c == 0 || c == 0xFFFF {
                return count;
            }
            out[count] = c;
            count += 1;
        }
        let name3 = self.name3;
        for &c in &name3 {
            if c == 0 || c == 0xFFFF {
                return count;
            }
            out[count] = c;
            count += 1;
        }
        count
    }
}
