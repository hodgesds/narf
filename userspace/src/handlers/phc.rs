// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux dynamic CLOCKFD dispatch for precision hardware clock descriptors.
use super::*;
use crate::errno::wire::{EACCES, EFAULT, EINVAL};
use alloc::sync::Arc;
fn dynamic(id: i32) -> bool {
    id < 0 && id & 7 == 3
}
pub(crate) fn clock(id: i32, write: bool) -> Result<Arc<dyn narf_time::phc::HardwareClock>, i64> {
    clock_desc(id, write).map(|(clock, _)| clock)
}
/// Linux `get_clock_desc`: the clock behind a dynamic clock fd, with its
/// registry state (`struct ptp_clock`) when it is a `/dev/ptp<N>` fd.
fn clock_desc(
    id: i32,
    write: bool,
) -> Result<
    (
        Arc<dyn narf_time::phc::HardwareClock>,
        Option<narf_time::phc::ClockHandle>,
    ),
    i64,
> {
    let fd = (!(id >> 3)) as u32;
    let (ops, flags) = crate::fd::with_table(current_task_id(), |t| {
        t.get(fd)
            .map(|e| (e.ops.clone(), t.status_flags(fd).unwrap_or(0)))
    })
    .flatten()
    .ok_or(EINVAL)?;
    if write && !crate::fd::opened_for_writing(flags) {
        return Err(EACCES);
    }
    let clock = ops.hardware_clock().ok_or(EINVAL)?;
    Ok((clock, ops.ptp_clock()))
}
/// `time32`: the caller is the i386 `clock_gettime32`, whose output is an
/// 8-byte `struct old_timespec32` (`put_old_timespec32`).
pub(super) fn gettime(id: i32, ptr: u64, time32: bool) -> Option<i64> {
    if !dynamic(id) {
        return None;
    }
    Some(
        (|| {
            let clock = clock(id, false)?;
            let ns = clock.read_ns().map_err(|e| -i64::from(e))?;
            let (sec, nsec) = ((ns / 1_000_000_000) as i64, (ns % 1_000_000_000) as i64);
            let mut bytes = [0u8; 16];
            let len = if time32 {
                bytes[..4].copy_from_slice(&(sec as i32).to_ne_bytes());
                bytes[4..8].copy_from_slice(&(nsec as i32).to_ne_bytes());
                8
            } else {
                bytes[..8].copy_from_slice(&sec.to_ne_bytes());
                bytes[8..].copy_from_slice(&nsec.to_ne_bytes());
                16
            };
            // SAFETY: guarded user copy validates the output timespec.
            unsafe { copy_to_user(ptr, &bytes[..len]) }.map_err(|_| EFAULT)?;
            Ok::<i64, i64>(0)
        })()
        .unwrap_or_else(|e| e),
    )
}
pub(super) fn getres(id: i32, ptr: u64) -> Option<i64> {
    if !dynamic(id) {
        return None;
    }
    Some(
        (|| {
            let _ = clock(id, false)?;
            if ptr != 0 {
                let mut bytes = [0u8; 16];
                bytes[8..].copy_from_slice(&1i64.to_ne_bytes());
                // SAFETY: guarded user copy validates the optional timespec.
                unsafe { copy_to_user(ptr, &bytes) }.map_err(|_| EFAULT)?;
            }
            Ok::<i64, i64>(0)
        })()
        .unwrap_or_else(|e| e),
    )
}
/// `KTIME_SEC_MAX` (`KTIME_MAX / NSEC_PER_SEC`).
const KTIME_SEC_MAX: u64 = (i64::MAX / 1_000_000_000) as u64;
/// Linux `clock_settime` on a dynamic clock: the syscall's
/// `get_timespec64` (-EFAULT), then `pc_clock_settime`
/// (kernel/time/posix-clock.c): `timespec64_valid_strict` (-EINVAL for
/// sec < 0, nsec outside [0, NSEC_PER_SEC) or sec >= KTIME_SEC_MAX),
/// `get_clock_desc` (-EINVAL), a descriptor without FMODE_WRITE -EACCES,
/// then the clock. The posix-clock layer has no capability check: the fd
/// mode is the authority.
pub(super) fn settime(id: i32, ptr: u64) -> Option<i64> {
    if !dynamic(id) {
        return None;
    }
    Some(
        (|| {
            let mut bytes = [0u8; 16];
            // SAFETY: guarded user copy validates the input timespec.
            unsafe { copy_from_user(&mut bytes, ptr) }.map_err(|_| EFAULT)?;
            let sec = i64::from_ne_bytes(bytes[..8].try_into().unwrap());
            let ns = i64::from_ne_bytes(bytes[8..].try_into().unwrap());
            if sec < 0 || !(0..1_000_000_000).contains(&ns) || sec as u64 >= KTIME_SEC_MAX {
                return Err(EINVAL);
            }
            let clock = clock(id, true)?;
            let time = (sec as u64) * 1_000_000_000 + ns as u64;
            clock.set_ns(time).map_err(|e| -i64::from(e))?;
            Ok::<i64, i64>(0)
        })()
        .unwrap_or_else(|e| e),
    )
}
pub(super) fn adjtime(id: i32, ptr: u64) -> Option<i64> {
    if !dynamic(id) {
        return None;
    }
    Some(
        (|| {
            let mut bytes = [0u8; TIMEX_SZ];
            // SAFETY: Linux reads the complete timex before resolving the clock.
            unsafe { copy_from_user(&mut bytes, ptr) }.map_err(|_| EFAULT)?;
            let modes = u32::from_ne_bytes(bytes[..4].try_into().unwrap());
            // `pc_clock_adjtime` (kernel/time/posix-clock.c): a
            // descriptor not open for writing may only read (modes 0,
            // -EACCES otherwise); no capability check, the fd mode is the
            // authority.
            let (clock, ptp) = clock_desc(id, modes != 0)?;
            // `ptp_clock_adjtime`: the modes, `max_adj`, the offset and
            // phase checks are the PHC core's; the `/dev/ptp<N>` fd's
            // registry state carries `ptp->dialed_frequency`.
            let mut tx = narf_time::phc::PhcTimex {
                modes,
                offset: timex_i64(&bytes, TIMEX_OFF_OFFSET),
                freq: timex_i64(&bytes, TIMEX_OFF_FREQ),
                time_sec: timex_i64(&bytes, TIMEX_OFF_TIME_SEC),
                time_usec: timex_i64(&bytes, TIMEX_OFF_TIME_USEC),
            };
            match ptp {
                Some(ptp) => ptp.adjtime(&mut tx),
                None => narf_time::phc::clock_adjtime(&*clock, &mut tx),
            }
            .map_err(|e| -i64::from(e))?;
            // Linux copies the timex back as the core left it: only a
            // modes-0 read changes `freq` (the exact dialed frequency).
            timex_put_i64(&mut bytes, TIMEX_OFF_FREQ, tx.freq);
            // SAFETY: guarded copy validates the output timex after driver success.
            unsafe { copy_to_user(ptr, &bytes) }.map_err(|_| EFAULT)?;
            Ok::<i64, i64>(0)
        })()
        .unwrap_or_else(|e| e),
    )
}
