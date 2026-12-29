// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: mm/swapfile.c, include/linux/swap.h.

//! `swapon(2)` and `swapoff(2)`.
//!
//! aarch64 page tables have no swap entries here, so there both calls are
//! `ENOSYS`, as on a Linux kernel without `CONFIG_SWAP`.

#[allow(unused_imports)]
use narf_lib::tcb_arena::TcbArc;
use super::*;

use narf_filesystem::swapfile::{self, SwapOnError, SwapOnOptions};
use narf_filesystem::{FileOps, FileType};
use narf_memory::swap::SwapError;

const SWAP_FLAG_PREFER: u32 = 0x8000;
const SWAP_FLAG_PRIO_MASK: u32 = 0x7fff;
const SWAP_FLAG_DISCARD: u32 = 0x10000;
const SWAP_FLAG_DISCARD_ONCE: u32 = 0x20000;
const SWAP_FLAG_DISCARD_PAGES: u32 = 0x40000;
const SWAP_FLAGS_VALID: u32 = SWAP_FLAG_PRIO_MASK
    | SWAP_FLAG_PREFER
    | SWAP_FLAG_DISCARD
    | SWAP_FLAG_DISCARD_ONCE
    | SWAP_FLAG_DISCARD_PAGES;

/// Failed attempts in a row, about 1 ms apart, to find a frame for a page
/// before swapoff reports that memory is too short for the area's contents.
const MEMORY_RETRIES: u32 = 1000;

/// `file_open_name(name, O_RDWR | O_LARGEFILE, 0)` without a descriptor: the
/// path where its walk ended and the file. Errors are positive errnos, in the order
/// `open(2)` finds them.
fn open_area(name: u64) -> Result<(CheckedPath, TcbArc<dyn FileOps>), i64> {
    let raw = copy_user_cstr_checked(name, 4096)?;
    let task = current_task_id();
    let found = user_path_lookup(task, -100, &raw, true, false)?;
    let kind = found.stat.mode.file_type;
    if kind == FileType::Dir {
        return Err(EISDIR);
    }
    let path = found.path;
    let ops = resolve_file_absolute_ext(&path, true).ok_or(ENOENT)?;
    let device = matches!(kind, FileType::Block | FileType::Special);
    // A device node on a read-only mount may be opened for writing. A mount
    // that was made read-only under an active swap file, which a bind remount
    // does not refuse here, must not keep it from being switched off.
    if !device && !swapfile::is_active(ops.as_ref()) && mnt_want_write(&path).is_err() {
        return Err(EROFS);
    }
    let (uid, gid) = ops.owners();
    node_permission(
        task,
        Some(ops.as_ref()),
        ops.stat().mode.perms,
        uid,
        gid,
        false,
        narf_filesystem::AccessRequest {
            read: true,
            write: true,
            exec: false,
        },
    )?;
    if device && current_mount_flags_at(&path) & narf_filesystem::mnt_flags::NODEV != 0 {
        return Err(EACCES);
    }
    #[cfg(feature = "cgroup")]
    if kind == FileType::Block {
        let (major, minor) = crate::cgroup_bpf::decode_dev(ops.rdev());
        crate::cgroup_bpf::check_dev_permission(
            task_to_pid_raw(task).unwrap_or(task),
            crate::cgroup_bpf::DEVCG_DEV_BLOCK,
            major,
            minor,
            crate::cgroup_bpf::DEVCG_ACC_READ | crate::cgroup_bpf::DEVCG_ACC_WRITE,
        )
        .map_err(|error| -error)?;
    }
    if immutable_check(ops.inode_flags(), true).is_err() {
        return Err(EPERM);
    }
    // `do_dentry_open`. An active area refuses to run by itself, so nothing has to
    // be held for it.
    crate::fd::get_write_access(&ops, mount_active_at(task, &path).as_deref())?;
    // `security_file_open`.
    let open = crate::landlock::OpenFor {
        read: true,
        write: true,
        exec: false,
    };
    crate::landlock::file_open(task, &path, crate::landlock::Found::File(&*ops), open)?;
    // `blkdev_open` of a write-protected device.
    if kind == FileType::Block
        && ops
            .swap_device()
            .is_some_and(|device| device.is_read_only())
    {
        return Err(EACCES);
    }
    Ok((path, ops))
}

/// The registered block devices that a claim on the block node `device`
/// covers ([`swapfile::claimed_with`]).
fn claimed_devices(device: &dyn FileOps) -> alloc::vec::Vec<&'static str> {
    let rdev = device.rdev();
    narf_block::block_devices()
        .iter()
        .find(|entry| {
            narf_filesystem::devfs_block::lookup_block_file(entry.name)
                .is_some_and(|file| file.rdev() == rdev)
        })
        .map(|entry| swapfile::claimed_with(entry.name))
        .unwrap_or_default()
}

/// Whether a swap area lives on the block node `device`, on its disk or on a
/// partition of it.
pub(crate) fn device_holds_swap(device: &dyn FileOps) -> bool {
    swapfile::any_active()
        && claimed_devices(device)
            .into_iter()
            .any(swapfile::device_holds_area)
}

/// Whether a filesystem is mounted from `device`, from its disk or from a
/// partition of it.
fn device_is_mounted(device: &dyn FileOps) -> bool {
    let claimed = claimed_devices(device);
    narf_filesystem::mount_sources().iter().any(|source| {
        let resolved = if source.starts_with('/') {
            resolve_vfs_symlink_path(source, true)
        } else {
            None
        };
        let source = resolved.as_deref().unwrap_or(source);
        narf_filesystem::fs_registry::block_source_name(source)
            .is_some_and(|mounted| claimed.contains(&mounted))
    })
}

fn swapon(name: u64, flags: u32) -> Result<(), i64> {
    if flags & !SWAP_FLAGS_VALID != 0 {
        return Err(EINVAL);
    }
    if !capable(CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    // `alloc_swap_info` comes before the name.
    if narf_memory::swap_area_descs().len() >= narf_memory::swap::MAX_SWAP_AREAS {
        return Err(EPERM);
    }
    let (path, file) = open_area(name)?;
    let node = file.clone();
    let is_device = file.stat().mode.file_type == FileType::Block;
    if is_device && device_holds_swap(node.as_ref()) {
        return Err(EBUSY);
    }
    let in_use = || is_device && device_is_mounted(node.as_ref());
    // That of the file, so before the walk is let go of.
    let mount = (!is_device)
        .then(|| mount_active_at(current_task_id(), &path))
        .flatten();
    // `SWAP_FLAG_DISCARD` alone means both kinds; the two others narrow it
    // down, and mean nothing without it.
    let discard = flags & SWAP_FLAG_DISCARD != 0;
    let once = flags & SWAP_FLAG_DISCARD_ONCE != 0;
    let pages = flags & SWAP_FLAG_DISCARD_PAGES != 0;
    let options = SwapOnOptions {
        priority: (flags & SWAP_FLAG_PREFER != 0).then_some((flags & SWAP_FLAG_PRIO_MASK) as u16),
        discard_area: discard && (once || !pages),
        discard_pages: discard && !once,
    };
    let path = path.into_path();
    swapfile::activate(path, file, mount, options, in_use).map_err(|error| match error {
        SwapOnError::Busy => EBUSY,
        SwapOnError::Invalid => EINVAL,
        SwapOnError::NoMemory => ENOMEM,
        SwapOnError::TableFull => EPERM,
        SwapOnError::Fs(error) => copy_fs_errno(error),
    })
}

/// `swapon(path, flags)`.
pub(crate) fn sys_swapon(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    ctx.set_return(match swapon(args.arg0, args.arg1 as u32) {
        Ok(()) => SyscallReturn::ok(0),
        Err(errno) => errno_ret(errno),
    });
}

/// How [`unuse`] gets on with one area.
struct Unusing {
    swap_type: u8,
    short_of_memory: u32,
    least: u64,
}

impl Unusing {
    /// Before the next page is read: whether there is none left.
    fn is_done(&mut self) -> Result<bool, i64> {
        let used = narf_memory::swap_area_used(self.swap_type).unwrap_or(0);
        if used == 0 {
            return Ok(true);
        }
        if used < self.least {
            self.least = used;
            self.short_of_memory = 0;
        }
        if has_interrupting_signal(current_task_id()) {
            return Err(EINTR);
        }
        Ok(false)
    }

    /// `read` is what became of a page, or says that there are no more here. Whether to go
    /// on.
    fn goes_on(&mut self, read: Result<bool, SwapError>) -> Result<bool, i64> {
        match read {
            Ok(true) => {}
            Ok(false) => return Ok(false),
            Err(SwapError::ReclaimPressure(_)) => {
                self.short_of_memory += 1;
                if self.short_of_memory > MEMORY_RETRIES {
                    return Err(ENOMEM);
                }
                let _ = poll_blocking(narf_scheduler::narf_time::sleep_ms(1));
            }
            // Somebody reads it right now.
            Err(SwapError::Busy) => {}
            Err(SwapError::Io | SwapError::BackendFull) => return Err(EIO),
            Err(_) => return Err(ENOMEM),
        }
        cond_resched();
        Ok(true)
    }
}

/// `try_to_unuse`: read every page of the area back into memory, those of shared memory
/// first, and then free
/// the slots that only the swap cache still has. The area
/// takes no new ones meanwhile. A page in transit, or of an address space
/// that is being set up or torn down, is found by a later round.
fn unuse(swap_type: u8) -> Result<(), i64> {
    let mut area = Unusing {
        swap_type,
        short_of_memory: 0,
        least: u64::MAX,
    };
    loop {
        let mut at = narf_memory::shmem::UnuseAt::default();
        loop {
            if area.is_done()? {
                return Ok(());
            }
            if !area.goes_on(narf_memory::shmem::unuse(swap_type, &mut at))? {
                break;
            }
        }
        for space in all_address_spaces() {
            // `mmget_not_zero`: one whose last task is gone frees its own.
            let Some(space) = space.mmget_not_zero() else {
                continue;
            };
            let mut cursor = 0;
            loop {
                if area.is_done()? {
                    return Ok(());
                }
                if !area.goes_on(space.unuse_swap_area(swap_type, &mut cursor))? {
                    break;
                }
            }
        }
        narf_memory::swap_cache::release_area(swap_type);
        if narf_memory::swap_area_used(swap_type).is_none_or(|used| used == 0) {
            return Ok(());
        }
        if has_interrupting_signal(current_task_id()) {
            return Err(EINTR);
        }
        if poll_blocking(narf_scheduler::narf_time::sleep_ms(1)).is_none() {
            return Err(EINTR);
        }
    }
}

fn swapoff(name: u64) -> Result<(), i64> {
    if !capable(CAP_SYS_ADMIN) {
        return Err(EPERM);
    }
    let (_, file) = open_area(name)?;
    // Of two calls for one area the second finds it inactive.
    let swap_type = swapfile::start_deactivation(file.as_ref()).ok_or(EINVAL)?;
    // `security_vm_enough_memory_mm(current->mm, p->pages)`, given back at once: the
    // area does not count any more.
    let total_vm = crate::active_user_as().map(|aspace| aspace.total_vm());
    let area = (narf_memory::swap_area_descs().iter())
        .find(|area| area.swap_type == swap_type)
        .and_then(|area| area.capacity_pages);
    if !narf_memory::commit::still_enough(area.unwrap_or(0), total_vm) {
        narf_memory::set_swap_area_writable(swap_type, true);
        return Err(ENOMEM);
    }
    let removed = unuse(swap_type).and_then(|()| {
        // Only a discard of freed slots can still be under way.
        while swapfile::finish_deactivation(swap_type).is_err() {
            if poll_blocking(narf_scheduler::narf_time::sleep_ms(1)).is_none() {
                return Err(EINTR);
            }
        }
        Ok(())
    });
    if removed.is_err() {
        narf_memory::set_swap_area_writable(swap_type, true);
    }
    removed
}

/// `swapoff(path)`.
pub(crate) fn sys_swapoff(ctx: &mut dyn TrapContext) {
    let name = ctx.args().arg0;
    ctx.set_return(match swapoff(name) {
        Ok(()) => SyscallReturn::ok(0),
        Err(errno) => errno_ret(errno),
    });
}
