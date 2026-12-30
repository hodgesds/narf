// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/sys/power` beyond `state` (which [`crate::sysfs_bridge`] owns):
//! Linux `kernel/power/main.c` and `kernel/power/hibernate.c`.
//!
//! | file | backing |
//! |---|---|
//! | `mem_sleep` (rw) | [`crate::mem_sleep`]: what `mem` means |
//! | `disk` (rw) | [`crate::system::current_hibernation_mode`] |
//! | `resume`, `resume_offset` (rw) | `narf.resume=` / `narf.resume_offset=`, or the last write |
//! | `image_size`, `reserved_size` (rw) | [`crate::hibernate::snapshot`]'s sizing |
//! | `pm_async`, `sync_on_suspend` (rw) | [`crate::pm_sync`] |
//! | `wakeup_count` (rw) | [`narf_bus::wakeup_count`] |
//! | `pm_freeze_timeout` (rw) | [`crate::freezer::freeze_timeout_msecs`] |
//! | `pm_wakeup_irq` (ro) | [`narf_interrupts::wake::last_wakeup`] |
//! | `suspend_stats/*` (ro) | [`crate::suspend_stats`] |
//! | `pm_test` (rw) | [`crate::pm_debug`]: suspend test level |
//! | `pm_print_times`, `pm_debug_messages` (rw) | [`crate::pm_debug`] |
//! | `pm_trace`, `pm_trace_dev_match` (rw) | [`crate::pm_debug`] |
//! | `autosleep` (rw) | [`crate::autosleep`]: opportunistic suspend state |
//! | `wake_lock`, `wake_unlock` (rw) | [`crate::autosleep`] wake-lock registry |
//!
//! Access control is the files' root-owned 0644 mode, as for `state`.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use narf_filesystem::sysfs::{
    get_or_create_child, kobject_add_attr, kobject_add_fallible_attr, kobject_add_writable_attr,
    Kobject,
};
use narf_filesystem::FsError;

use crate::mem_sleep::MemSleep;
use crate::suspend_stats::SuspendStep;
use crate::system::HibernationMode;
use narf_lib::tcb_arena::TcbArc;

/// Register the files under `power` (`/sys/power`).
pub fn populate(power: &TcbArc<Kobject>) {
    kobject_add_writable_attr(power, "mem_sleep", mem_sleep_show, mem_sleep_store);
    kobject_add_writable_attr(power, "disk", disk_show, disk_store);
    kobject_add_writable_attr(power, "resume", resume_show, resume_store);
    kobject_add_writable_attr(
        power,
        "resume_offset",
        resume_offset_show,
        resume_offset_store,
    );
    kobject_add_writable_attr(power, "image_size", image_size_show, image_size_store);
    kobject_add_writable_attr(
        power,
        "reserved_size",
        reserved_size_show,
        reserved_size_store,
    );
    kobject_add_writable_attr(power, "pm_async", pm_async_show, pm_async_store);
    kobject_add_writable_attr(
        power,
        "sync_on_suspend",
        sync_on_suspend_show,
        sync_on_suspend_store,
    );
    kobject_add_writable_attr(power, "wakeup_count", wakeup_count_show, wakeup_count_store);
    narf_filesystem::sysfs::attr_wait::kobject_set_attr_wait(
        power,
        "wakeup_count",
        Arc::new(WakeupCountWait),
    );
    kobject_add_writable_attr(
        power,
        "pm_freeze_timeout",
        pm_freeze_timeout_show,
        pm_freeze_timeout_store,
    );
    kobject_add_fallible_attr(power, "pm_wakeup_irq", pm_wakeup_irq_show);
    kobject_add_writable_attr(power, "pm_test", pm_test_show, pm_test_store);
    kobject_add_writable_attr(
        power,
        "pm_print_times",
        pm_print_times_show,
        pm_print_times_store,
    );
    kobject_add_writable_attr(
        power,
        "pm_debug_messages",
        pm_debug_messages_show,
        pm_debug_messages_store,
    );
    kobject_add_writable_attr(power, "pm_trace", pm_trace_show, pm_trace_store);
    kobject_add_writable_attr(
        power,
        "pm_trace_dev_match",
        pm_trace_dev_match_show,
        pm_trace_dev_match_store,
    );
    kobject_add_writable_attr(power, "autosleep", autosleep_show, autosleep_store);
    kobject_add_writable_attr(power, "wake_lock", wake_lock_show, wake_lock_store);
    kobject_add_writable_attr(power, "wake_unlock", wake_lock_show, wake_unlock_store);
    populate_suspend_stats(power);
}

/// The text before the first newline (`memchr(buf, '\n', n)`).
pub(crate) fn first_line(data: &[u8]) -> &[u8] {
    match data.iter().position(|&b| b == b'\n') {
        Some(end) => &data[..end],
        None => data,
    }
}

/// Labels separated by spaces with the current one bracketed and the last
/// space turned into a newline (`mem_sleep_show`, `disk_show`). Nothing
/// offered reads empty, as Linux's `count == 0`.
fn bracketed<'a>(labels: impl Iterator<Item = (&'a str, bool)>) -> String {
    let mut out = String::new();
    for (label, current) in labels {
        if current {
            out.push('[');
            out.push_str(label);
            out.push_str("] ");
        } else {
            out.push_str(label);
            out.push(' ');
        }
    }
    if out.pop().is_some() {
        out.push('\n');
    }
    out
}

// ── autosleep / wake locks ─────────────────────────────────────────

/// `kernel/power/main.c::autosleep_show`: the current state alone.
fn autosleep_show() -> String {
    format!("{}\n", crate::autosleep::state().label())
}

/// `kernel/power/main.c::autosleep_store`: a state label; unsupported/unknown
/// is `-EINVAL` and leaves the state unchanged. `mem` becomes the `mem_sleep`
/// choice here, so with `s2idle` the file reads `freeze` afterwards.
fn autosleep_store(data: &[u8]) -> Result<(), FsError> {
    use crate::autosleep::Autosleep;
    let label = core::str::from_utf8(first_line(data)).map_err(|_| FsError::InvalidData)?;
    let next = match Autosleep::parse(label).ok_or(FsError::InvalidData)? {
        Autosleep::Mem if crate::mem_sleep::current() == MemSleep::S2idle => Autosleep::Freeze,
        state => state,
    };
    crate::autosleep::set_state(next).map_err(|()| FsError::InvalidData)
}

/// `kernel/power/wakelock.c::wake_lock_show`: held lock names,
/// space-separated (empty when none).
fn wake_lock_show() -> String {
    let names = crate::autosleep::active_locks();
    if names.is_empty() {
        return String::new();
    }
    let mut out = names.join(" ");
    out.push('\n');
    out
}

/// `wake_lock_store`: `name [timeout_ms]`.
fn wake_lock_store(data: &[u8]) -> Result<(), FsError> {
    let text = core::str::from_utf8(first_line(data)).map_err(|_| FsError::InvalidData)?;
    let mut parts = text.split_whitespace();
    let name = parts.next().ok_or(FsError::InvalidData)?;
    let timeout = match parts.next() {
        None => None,
        Some(raw) => Some(raw.parse::<u64>().map_err(|_| FsError::InvalidData)?),
    };
    if parts.next().is_some() {
        return Err(FsError::InvalidData);
    }
    crate::autosleep::wake_lock(name, timeout).map_err(|()| FsError::InvalidData)
}

/// `wake_unlock_store`: `name`; unknown names are `-EINVAL`.
fn wake_unlock_store(data: &[u8]) -> Result<(), FsError> {
    let text = core::str::from_utf8(first_line(data)).map_err(|_| FsError::InvalidData)?;
    let name = text.split_whitespace().next().ok_or(FsError::InvalidData)?;
    crate::autosleep::wake_unlock(name).map_err(|()| FsError::InvalidData)
}

// ── mem_sleep ──────────────────────────────────────────────────────

/// `kernel/power/main.c::mem_sleep_show`.
fn mem_sleep_show() -> String {
    let current = crate::mem_sleep::current();
    bracketed(
        MemSleep::ALL
            .into_iter()
            .filter(|s| s.supported())
            .map(|s| (s.label(), s == current)),
    )
}

/// `kernel/power/main.c::mem_sleep_store` (`decode_suspend_state`): an
/// offered label, up to an optional newline, else `-EINVAL`; `-EBUSY` while
/// autosleep is on.
fn mem_sleep_store(data: &[u8]) -> Result<(), FsError> {
    if crate::autosleep::state() != crate::autosleep::Autosleep::Off {
        return Err(FsError::Busy);
    }
    let label = first_line(data);
    let state = MemSleep::ALL
        .into_iter()
        .find(|s| s.supported() && s.label().as_bytes() == label)
        .ok_or(FsError::InvalidData)?;
    crate::mem_sleep::set(state).map_err(|()| FsError::InvalidData)
}

// ── disk ───────────────────────────────────────────────────────────

/// The modes `/sys/power/disk` offers, in `hibernation_modes[]` order:
/// all of them (`CONFIG_SUSPEND` included), `platform` only with
/// `hibernation_ops`.
fn hibernation_modes() -> impl Iterator<Item = HibernationMode> {
    HibernationMode::ALL.into_iter().filter(|m| {
        *m != HibernationMode::Platform || crate::system::hibernation_platform_available()
    })
}

/// `kernel/power/hibernate.c::disk_show`.
fn disk_show() -> String {
    if !crate::hibernate::available() {
        return String::from("[disabled]\n");
    }
    let current = crate::system::current_hibernation_mode();
    bracketed(hibernation_modes().map(|m| (m.label(), m == current)))
}

/// `kernel/power/hibernate.c::disk_store`: `-EPERM` without hibernation,
/// `-EINVAL` for an unknown or unoffered mode.
fn disk_store(data: &[u8]) -> Result<(), FsError> {
    if !crate::hibernate::available() {
        return Err(FsError::OperationNotPermitted);
    }
    let label = first_line(data);
    let mode = HibernationMode::ALL
        .into_iter()
        .find(|m| m.label().as_bytes() == label)
        .ok_or(FsError::InvalidData)?;
    crate::system::set_hibernation_mode(mode).map_err(|()| FsError::InvalidData)
}

// ── resume / resume_offset ─────────────────────────────────────────

/// `swsusp_resume_device` once written (`major << 32 | minor`);
/// `u64::MAX` until then, when the boot's `narf.resume=` applies.
static RESUME_DEVICE: AtomicU64 = AtomicU64::new(u64::MAX);
/// `swsusp_resume_block` once written.
static RESUME_OFFSET: AtomicU64 = AtomicU64::new(0);
static RESUME_OFFSET_WRITTEN: AtomicBool = AtomicBool::new(false);

/// `include/linux/kdev_t.h::new_decode_dev`.
pub fn new_decode_dev(dev: u32) -> (u32, u32) {
    ((dev & 0xfff00) >> 8, (dev & 0xff) | ((dev >> 12) & 0xfff00))
}

/// The `MAJ:MIN` of the registered block device `name` (`/dev/` optional),
/// as `stat` on its device node reports it.
pub fn block_device_number(name: &str) -> Option<(u32, u32)> {
    let name = name.strip_prefix("/dev/").unwrap_or(name);
    let file = narf_filesystem::devfs_block::lookup_block_file(name)?;
    Some(new_decode_dev(file.rdev() as u32))
}

/// The resume device: the last `/sys/power/resume` write, else the block
/// device `narf.resume=` names (`0:0` when none, or when it is not there).
pub fn resume_device() -> (u32, u32) {
    match RESUME_DEVICE.load(Ordering::Acquire) {
        u64::MAX => narf_boot::args()
            .value("narf.resume")
            .and_then(block_device_number)
            .unwrap_or((0, 0)),
        v => ((v >> 32) as u32, v as u32),
    }
}

/// The resume offset in 4 KiB blocks: the last write, else
/// `narf.resume_offset=`.
pub fn resume_offset() -> u64 {
    if RESUME_OFFSET_WRITTEN.load(Ordering::Acquire) {
        return RESUME_OFFSET.load(Ordering::Acquire);
    }
    narf_boot::args()
        .parse_value("narf.resume_offset")
        .unwrap_or(0)
}

/// `kernel/power/hibernate.c::resume_show`.
fn resume_show() -> String {
    let (major, minor) = resume_device();
    format!("{major}:{minor}\n")
}

/// Leading decimal digits of `s` (sscanf `%u`, digits only).
fn scan_u32(s: &str) -> Option<(u32, &str)> {
    let end = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if end == 0 {
        return None;
    }
    let mut v: u32 = 0;
    for d in s[..end].bytes() {
        v = v.wrapping_mul(10).wrapping_add(u32::from(d - b'0'));
    }
    Some((v, &s[end..]))
}

/// `resume_store`'s fallbacks after `lookup_bdev`: `MAJ:MIN` (sscanf
/// `"%u:%u%c" == 2`), `MAJ:MIN:OFFSET` (`"%u:%u:%u:%c" == 3`, the offset
/// unused), else a hexadecimal `dev_t` (`simple_strtoul(name, &p, 16)`,
/// `new_decode_dev`) with nothing after it.
fn parse_resume_device(name: &str) -> Result<(u32, u32), FsError> {
    let colon_form = scan_u32(name).and_then(|(major, rest)| {
        let (minor, rest) = scan_u32(rest.strip_prefix(':')?)?;
        if rest.is_empty() {
            return Some((major, minor));
        }
        let (_offset, rest) = scan_u32(rest.strip_prefix(':')?)?;
        (!rest.starts_with(':')).then_some((major, minor))
    });
    if let Some((major, minor)) = colon_form {
        // MKDEV keeps 12 major and 20 minor bits; a value that does not
        // survive the round trip is -EINVAL.
        if major >= 1 << 12 || minor >= 1 << 20 {
            return Err(FsError::InvalidData);
        }
        return Ok((major, minor));
    }
    let hex = name
        .strip_prefix("0x")
        .or_else(|| name.strip_prefix("0X"))
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_hexdigit()))
        .unwrap_or(name);
    let mut v: u64 = 0;
    for c in hex.chars() {
        let d = c.to_digit(16).ok_or(FsError::InvalidData)?;
        v = v.wrapping_mul(16).wrapping_add(u64::from(d));
    }
    Ok(new_decode_dev(v as u32))
}

/// `kernel/power/hibernate.c::resume_store`. Without hibernation the
/// write is accepted and ignored, as Linux's. Otherwise a `/dev/` path of
/// a registered block device, `MAJ:MIN[:OFFSET]` or a hex `dev_t` becomes
/// the resume device.
///
/// LINUX-GAP: Linux then runs `software_resume()` at once (the initramfs
/// resume trigger). NARF's [`crate::hibernate::software_resume`] runs once,
/// as a late initcall from `narf.resume=`, before userspace; restoring an
/// image under a running userspace is not attempted. The written device is
/// recorded and shown, and the image location is still the image file's
/// (`narf.hibernate_file=`).
fn resume_store(data: &[u8]) -> Result<(), FsError> {
    if !crate::hibernate::available() {
        return Ok(());
    }
    let name = data.strip_suffix(b"\n").unwrap_or(data);
    let name = core::str::from_utf8(name).map_err(|_| FsError::InvalidData)?;
    let (major, minor) = match name.strip_prefix("/dev/").and_then(block_device_number) {
        Some(dev) => dev,
        None => parse_resume_device(name)?,
    };
    RESUME_DEVICE.store(u64::from(major) << 32 | u64::from(minor), Ordering::Release);
    Ok(())
}

/// `kernel/power/hibernate.c::resume_offset_show`.
fn resume_offset_show() -> String {
    format!("{}\n", resume_offset())
}

/// `kernel/power/hibernate.c::resume_offset_store` (`kstrtoull(buf, 0)`).
///
/// LINUX-GAP: recorded and shown, like `resume`; the boot-time resume
/// reads `narf.resume_offset=`.
fn resume_offset_store(data: &[u8]) -> Result<(), FsError> {
    let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
    let offset = narf_filesystem::fsopts::kstrtou64(text, 0).ok_or(FsError::InvalidData)?;
    RESUME_OFFSET.store(offset, Ordering::Release);
    RESUME_OFFSET_WRITTEN.store(true, Ordering::Release);
    Ok(())
}

// ── image_size / reserved_size ─────────────────────────────────────

/// `sscanf(buf, "%lu", &v) == 1`: leading white space, then at least one
/// decimal digit (no sign); the digits wrap as `simple_strntoull` does and
/// anything after them is ignored.
fn scan_ulong(data: &[u8]) -> Option<u64> {
    let start = data
        .iter()
        .position(|b| !matches!(b, b' ' | b'\t' | b'\n' | b'\x0b' | b'\x0c' | b'\r'))?;
    let rest = &data[start..];
    let n = rest.iter().take_while(|b| b.is_ascii_digit()).count();
    if n == 0 {
        return None;
    }
    Some(rest[..n].iter().fold(0u64, |v, &d| {
        v.wrapping_mul(10).wrapping_add(u64::from(d - b'0'))
    }))
}

/// `kernel/power/hibernate.c::image_size_show`.
fn image_size_show() -> String {
    format!("{}\n", crate::hibernate::snapshot::image_size())
}

/// `kernel/power/hibernate.c::image_size_store`: the snapshot shrinks the
/// reclaimable caches towards it ([`crate::hibernate::snapshot::preallocate`]).
fn image_size_store(data: &[u8]) -> Result<(), FsError> {
    let size = scan_ulong(data).ok_or(FsError::InvalidData)?;
    crate::hibernate::snapshot::set_image_size(size);
    Ok(())
}

/// `kernel/power/hibernate.c::reserved_size_show`.
fn reserved_size_show() -> String {
    format!("{}\n", crate::hibernate::snapshot::reserved_size())
}

/// `kernel/power/hibernate.c::reserved_size_store`: it lowers the largest
/// image the snapshot keeps and widens its copy margin.
fn reserved_size_store(data: &[u8]) -> Result<(), FsError> {
    let size = scan_ulong(data).ok_or(FsError::InvalidData)?;
    crate::hibernate::snapshot::set_reserved_size(size);
    Ok(())
}

// ── pm_async / sync_on_suspend ─────────────────────────────────────

/// `kstrtoul(buf, 10, &val)` with `val > 1` refused: the 0/1 switches.
fn parse_switch(data: &[u8]) -> Result<u32, FsError> {
    let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
    match narf_filesystem::fsopts::kstrtou64(text, 10) {
        Some(v @ 0..=1) => Ok(v as u32),
        _ => Err(FsError::InvalidData),
    }
}

/// `kernel/power/main.c::pm_async_show`.
fn pm_async_show() -> String {
    format!("{}\n", crate::pm_sync::pm_async_enabled())
}

/// `kernel/power/main.c::pm_async_store` (see the LINUX-GAP at
/// [`crate::pm_sync::pm_async_enabled`]).
fn pm_async_store(data: &[u8]) -> Result<(), FsError> {
    crate::pm_sync::set_pm_async(parse_switch(data)?);
    Ok(())
}

/// `kernel/power/main.c::sync_on_suspend_show`.
fn sync_on_suspend_show() -> String {
    format!("{}\n", u8::from(crate::pm_sync::sync_on_suspend_enabled()))
}

/// `kernel/power/main.c::sync_on_suspend_store`: whether suspend runs
/// [`crate::pm_sync::pm_sleep_fs_sync`] first.
fn sync_on_suspend_store(data: &[u8]) -> Result<(), FsError> {
    crate::pm_sync::set_sync_on_suspend(parse_switch(data)? == 1);
    Ok(())
}

// ── wakeup_count ───────────────────────────────────────────────────

/// `kernel/power/main.c::wakeup_count_show`: `pm_get_wakeup_count(&val,
/// true)`. The read waits ([`WakeupCountWait`]) while wakeup events are in
/// progress, and a signal ends that wait with `-EINTR`; then this shows the
/// registered count.
fn wakeup_count_show() -> String {
    format!("{}\n", narf_bus::wakeup_count::pm_get_wakeup_count().0)
}

/// The blocking half of `pm_get_wakeup_count(&count, true)`: a read waits
/// on `wakeup_count_wait_queue` until no wakeup event is in progress.
struct WakeupCountWait;

impl narf_filesystem::sysfs::attr_wait::AttrWait for WakeupCountWait {
    fn ready(&self) -> bool {
        narf_bus::wakeup_count::pm_get_wakeup_count().1
    }
    fn arm(&self, id: u64, waker: &core::task::Waker) {
        narf_bus::wakeup_count::arm_wait(id, waker);
    }
    fn disarm(&self, id: u64) {
        narf_bus::wakeup_count::disarm_wait(id);
    }
}

/// `kernel/power/main.c::wakeup_count_store`: `sscanf(buf, "%u")`, then
/// `pm_save_wakeup_count`; `-EINVAL` when the count is stale or an event
/// is in progress.
fn wakeup_count_store(data: &[u8]) -> Result<(), FsError> {
    let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
    let (count, _) = scan_u32(text.trim_start()).ok_or(FsError::InvalidData)?;
    if narf_bus::wakeup_count::pm_save_wakeup_count(count) {
        Ok(())
    } else {
        Err(FsError::InvalidData)
    }
}

// ── pm_freeze_timeout / pm_wakeup_irq ──────────────────────────────

/// `kernel/power/main.c::pm_freeze_timeout_show`.
fn pm_freeze_timeout_show() -> String {
    format!("{}\n", crate::freezer::freeze_timeout_msecs())
}

/// `kernel/power/main.c::pm_freeze_timeout_store` (`kstrtoul(buf, 10)`,
/// stored into the `unsigned int`).
fn pm_freeze_timeout_store(data: &[u8]) -> Result<(), FsError> {
    let text = core::str::from_utf8(data).map_err(|_| FsError::InvalidData)?;
    let msecs = narf_filesystem::fsopts::kstrtou64(text, 10).ok_or(FsError::InvalidData)?;
    crate::freezer::set_freeze_timeout_msecs(msecs as u32);
    Ok(())
}

/// `kernel/power/main.c::pm_wakeup_irq_show`: the interrupt (NARF's IRQ
/// number is its vector, as `/proc/interrupts` prints) that ended the
/// last suspend, `-ENODATA` when none did.
fn pm_wakeup_irq_show() -> Result<String, FsError> {
    match narf_interrupts::wake::last_wakeup() {
        Some(irq) if irq != 0 => Ok(format!("{irq}\n")),
        _ => Err(FsError::NoData),
    }
}

// ── suspend_stats ──────────────────────────────────────────────────

/// `suspend_attr_is_visible`: the hardware sleep times exist only when the
/// FADT declares low-power S0 idle.
fn hw_sleep_visible() -> bool {
    narf_acpi::fadt_pm().is_some_and(|fadt| fadt.low_power_s0)
}

/// `/sys/power/suspend_stats/` (`suspend_attr_group`).
fn populate_suspend_stats(power: &TcbArc<Kobject>) {
    use crate::suspend_stats::snapshot;
    let dir = get_or_create_child(power, "suspend_stats");
    kobject_add_attr(&dir, "success", || format!("{}\n", snapshot().success));
    kobject_add_attr(&dir, "fail", || format!("{}\n", snapshot().fail));
    for (name, step) in [
        ("failed_freeze", SuspendStep::Freeze),
        ("failed_prepare", SuspendStep::Prepare),
        ("failed_suspend", SuspendStep::Suspend),
        ("failed_suspend_late", SuspendStep::SuspendLate),
        ("failed_suspend_noirq", SuspendStep::SuspendNoirq),
        ("failed_resume", SuspendStep::Resume),
        ("failed_resume_early", SuspendStep::ResumeEarly),
        ("failed_resume_noirq", SuspendStep::ResumeNoirq),
    ] {
        kobject_add_attr(&dir, name, move || {
            format!("{}\n", snapshot().failures(step))
        });
    }
    kobject_add_attr(&dir, "last_failed_dev", || {
        format!("{}\n", snapshot().last_failed_dev())
    });
    kobject_add_attr(&dir, "last_failed_errno", || {
        format!("{}\n", snapshot().last_failed_errno())
    });
    kobject_add_attr(&dir, "last_failed_step", || {
        format!("{}\n", snapshot().last_failed_step())
    });
    if hw_sleep_visible() {
        kobject_add_attr(&dir, "last_hw_sleep", || {
            format!("{}\n", snapshot().last_hw_sleep)
        });
        kobject_add_attr(&dir, "total_hw_sleep", || {
            format!("{}\n", snapshot().total_hw_sleep)
        });
        kobject_add_attr(&dir, "max_hw_sleep", || {
            format!("{}\n", snapshot().max_hw_sleep)
        });
    }
}

// ── pm_test / pm_print_times / pm_debug_messages ───────────────────

/// `kernel/power/main.c::pm_test_show`: offered levels, current
/// bracketed. `processors` is absent until the suspend
/// core has those phases (see [`crate::pm_debug`]).
fn pm_test_show() -> String {
    let current = crate::pm_debug::test_level();
    bracketed(
        crate::pm_debug::PmTestLevel::ALL
            .into_iter()
            .map(|level| (level.label(), level == current)),
    )
}

/// `kernel/power/main.c::pm_test_store`: an offered label, up to an
/// optional newline, else `-EINVAL`.
fn pm_test_store(data: &[u8]) -> Result<(), FsError> {
    let level =
        crate::pm_debug::PmTestLevel::parse(first_line(data)).ok_or(FsError::InvalidData)?;
    crate::pm_debug::set_test_level(level);
    Ok(())
}

/// `kernel/power/main.c::pm_print_times_show`.
fn pm_print_times_show() -> String {
    format!("{}\n", u8::from(crate::pm_debug::print_times()))
}

/// `kernel/power/main.c::pm_print_times_store` (0/1 switch).
fn pm_print_times_store(data: &[u8]) -> Result<(), FsError> {
    crate::pm_debug::set_print_times(parse_switch(data)? == 1);
    Ok(())
}

/// `kernel/power/main.c::pm_debug_messages_show`.
fn pm_debug_messages_show() -> String {
    format!("{}\n", u8::from(crate::pm_debug::debug_messages()))
}

/// `kernel/power/main.c::pm_debug_messages_store` (0/1 switch).
fn pm_debug_messages_store(data: &[u8]) -> Result<(), FsError> {
    crate::pm_debug::set_debug_messages(parse_switch(data)? == 1);
    Ok(())
}

/// `kernel/power/main.c::pm_trace_show`.
fn pm_trace_show() -> String {
    format!("{}\n", u8::from(crate::pm_debug::trace()))
}

/// `kernel/power/main.c::pm_trace_store` (0/1 switch).
fn pm_trace_store(data: &[u8]) -> Result<(), FsError> {
    crate::pm_debug::set_trace(parse_switch(data)? == 1);
    Ok(())
}

/// `kernel/power/main.c::pm_trace_dev_match_show`.
fn pm_trace_dev_match_show() -> String {
    format!("{}\n", u8::from(crate::pm_debug::trace_dev_match()))
}

/// `kernel/power/main.c::pm_trace_dev_match_store` (0/1 switch).
fn pm_trace_dev_match_store(data: &[u8]) -> Result<(), FsError> {
    crate::pm_debug::set_trace_dev_match(parse_switch(data)? == 1);
    Ok(())
}

/// Forget written `resume` / `resume_offset` values.
#[doc(hidden)]
pub fn __reset_for_test() {
    RESUME_DEVICE.store(u64::MAX, Ordering::Release);
    RESUME_OFFSET.store(0, Ordering::Release);
    RESUME_OFFSET_WRITTEN.store(false, Ordering::Release);
}

#[cfg(feature = "kernel-test")]
#[path = "sysfs_power_tests.rs"]
mod tests;
