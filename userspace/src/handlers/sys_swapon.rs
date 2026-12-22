// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.
// Related Linux source: mm/swapfile.c, include/linux/swap.h.

//! `swapon(2)` and `swapoff(2)`.
//!
//! aarch64 page tables have no swap entries here, so there both calls are
//! `ENOSYS`, as on a Linux kernel without `CONFIG_SWAP`.

#[allow(unused_imports)]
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
/// resolved path and the file. Errors are positive errnos, in the order
/// `open(2)` finds them.
fn open_area(name: u64) -> Result<(alloc::string::String, Arc<dyn FileOps>), i64> {
    let raw = copy_user_cstr_checked(name, 4096)?;
    let task = current_task_id();
    let found = user_path_lookup(task, -100, &raw, true, false)?;
    let kind = found.stat.mode.file_type;
    if kind == FileType::Dir {
        return Err(EISDIR);
    }
    let path = resolve_vfs_symlink_path(&found.path, true).unwrap_or(found.path);
    let ops = resolve_file_absolute_ext(&path, true).ok_or(ENOENT)?;
    let device = matches!(kind, FileType::Block | FileType::Special);
    // A device node on a read-only mount may be opened for writing.
    if !device && mnt_want_write(&path).is_err() {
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
    if immutable_check(ops.inode_flags(), true, false).is_err() {
        return Err(EPERM);
    }
    if crate::landlock::landlock_check_open(task, &path, true, true).is_err() {
        return Err(EACCES);
    }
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

/// Whether a filesystem is mounted from `device`, or from the disk it is a
/// partition of or a partition of it (`bd_may_claim`).
fn device_is_mounted(device: &dyn FileOps) -> bool {
    let registered = narf_block::block_devices();
    let entry = |name: &str| registered.iter().find(|entry| entry.name == name);
    let rdev = device.rdev();
    let Some(this) = registered.iter().find(|entry| {
        narf_filesystem::devfs_block::lookup_block_file(entry.name)
            .is_some_and(|file| file.rdev() == rdev)
    }) else {
        return false;
    };
    narf_filesystem::mount_sources().iter().any(|source| {
        let resolved = if source.starts_with('/') {
            resolve_vfs_symlink_path(source, true)
        } else {
            None
        };
        let source = resolved.as_deref().unwrap_or(source);
        narf_filesystem::fs_registry::block_source_name(source)
            .and_then(entry)
            .is_some_and(|mounted| {
                mounted.name == this.name
                    || mounted.parent == Some(this.name)
                    || this.parent == Some(mounted.name)
            })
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
    if file.stat().mode.file_type == FileType::Block && device_is_mounted(file.as_ref()) {
        return Err(EBUSY);
    }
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
    swapfile::activate(path, file, options).map_err(|error| match error {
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

/// `try_to_unuse`: read every page of the area back into memory. The area
/// takes no new ones meanwhile. A page in transit, or of an address space
/// that is being set up or torn down, is found by a later round.
fn unuse(swap_type: u8) -> Result<(), i64> {
    let mut short_of_memory = 0;
    loop {
        for space in all_address_spaces() {
            // `mmget_not_zero`: one whose last task is gone frees its own.
            let Some(space) = space.mmget_not_zero() else {
                continue;
            };
            let mut cursor = 0;
            loop {
                if narf_memory::swap_area_used(swap_type) == Some(0) {
                    return Ok(());
                }
                if signal_pending_for_delivery(current_task_id()) != 0 {
                    return Err(EINTR);
                }
                match space.unuse_swap_area(swap_type, &mut cursor) {
                    Ok(true) => short_of_memory = 0,
                    Ok(false) => break,
                    Err(SwapError::ReclaimPressure(_)) => {
                        short_of_memory += 1;
                        if short_of_memory > MEMORY_RETRIES {
                            return Err(ENOMEM);
                        }
                        let _ = poll_blocking(narf_scheduler::narf_time::sleep_ms(1));
                    }
                    Err(SwapError::BackendFull) => return Err(EIO),
                    Err(_) => return Err(ENOMEM),
                }
                cond_resched();
            }
        }
        if narf_memory::swap_area_used(swap_type).is_none_or(|used| used == 0) {
            return Ok(());
        }
        if signal_pending_for_delivery(current_task_id()) != 0 {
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
    let swap_type = swapfile::swap_type_of(file.as_ref()).ok_or(EINVAL)?;
    // Of two calls for one area the second finds it inactive.
    if !narf_memory::set_swap_area_writable(swap_type, false) {
        return Err(EINVAL);
    }
    let removed = unuse(swap_type).and_then(|()| {
        // Only a discard of freed slots can still be under way.
        while let Err(error) = narf_memory::remove_swap_area(swap_type) {
            if error == narf_memory::swap::RemoveSwapError::NotFound {
                break;
            }
            if poll_blocking(narf_scheduler::narf_time::sleep_ms(1)).is_none() {
                return Err(EINTR);
            }
        }
        Ok(())
    });
    match removed {
        Ok(()) => swapfile::deactivated(swap_type),
        Err(_) => {
            narf_memory::set_swap_area_writable(swap_type, true);
        }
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
