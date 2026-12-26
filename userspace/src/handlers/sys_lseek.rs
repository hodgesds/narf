// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_lseek(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let fd = args.arg0 as u32;
    let offset = args.arg1 as i64;
    // `unsigned int whence`: the syscall ABI drops the upper register half.
    let whence = args.arg2 as u32 as u64;
    let task = current_task_id();
    // Linux errno: bad fd → -EBADF; bad whence / negative or overflowing
    // result → -EINVAL (was a blanket InvalidOp).
    //
    // `fdget_pos()` ignores O_PATH files (FMODE_PATH), so an O_PATH fd is
    // -EBADF here exactly like a closed one.
    let resolved = fd::with_table(task, |t| {
        let entry = t.get(fd)?;
        if t.status_flags(fd)? & crate::fd::O_PATH != 0 {
            return None;
        }
        Some((entry.ops.clone(), t.description(fd)?))
    });
    let (ops, description) = match resolved {
        Some(Some(v)) => v,
        _ => {
            ctx.set_return(errno_ret(EBADF));
            return;
        }
    };
    // `ksys_lseek`: `retval = -EINVAL; if (whence <= SEEK_MAX) ... vfs_llseek`
    // — an out-of-range whence is -EINVAL before vfs_llseek's FMODE_LSEEK
    // (-ESPIPE) test, so `lseek(pipe, 0, 99)` is EINVAL, not ESPIPE.
    const SEEK_MAX: u64 = 4; // SEEK_HOLE
    if whence > SEEK_MAX {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // Linux `fdget_pos`: only FMODE_ATOMIC_POS files lock their position.
    let _position_guard = if description.locks_position(ops.as_ref()) {
        match poll_blocking(description.position_lock.lock()) {
            Some(guard) => Some(guard),
            None => {
                ctx.set_return(errno_ret(EIO));
                return;
            }
        }
    } else {
        None
    };
    // A seek leaves the read-ahead state alone, as Linux's `f_ra` survives
    // `vfs_setpos`: the next read decides from where it lands whether it
    // continues the stream (#743).
    //
    // `vfs_llseek` → `file->f_op->llseek`. A file whose llseek owns f_pos
    // (`/proc/<pid>/mem`'s `mem_lseek`) gets the current position and its
    // answer becomes the new one.
    if let Some(result) = ops.llseek_pos(offset, whence as u32, description.offset()) {
        match result {
            Ok(v) => {
                description.set_offset(v);
                ctx.set_return(SyscallReturn::ok(v));
            }
            Err(errno) => ctx.set_return(errno_ret(errno)),
        }
        return;
    }
    // A device with its own seek semantics (`/dev/kmsg`'s record cursor)
    // answers entirely by itself.
    if let Some(result) = ops.llseek(offset, whence as u32) {
        match result {
            Ok(v) => ctx.set_return(SyscallReturn::ok(v)),
            Err(errno) => ctx.set_return(errno_ret(errno)),
        }
        return;
    }
    let current = description.offset();
    // Pipes, FIFOs and sockets are not seekable: `fs/pipe.c`'s
    // `pipefifo_fops` and net/socket.c's `socket_file_ops` define no
    // .llseek, so `fs/read_write.c::vfs_llseek` fails with -ESPIPE
    // (FMODE_LSEEK is never set on them). Succeeding here (the old
    // behaviour) let seek-probing callers — glibc stdio, coreutils —
    // believe a pipe had a movable file position.
    {
        use narf_filesystem::FileType;
        let ty = ops.stat().mode.file_type;
        if ty == FileType::Fifo || ty == FileType::Socket || !ops.positioned() {
            ctx.set_return(errno_ret(ESPIPE));
            return;
        }
    }
    const SEEK_DATA: u64 = 3;
    const SEEK_HOLE: u64 = 4;
    let eof = match whence {
        SEEK_END | SEEK_DATA | SEEK_HOLE => match poll_blocking(ops.seek_end()) {
            Some(Ok(eof)) => eof,
            Some(Err(error)) => {
                ctx.set_return(errno_ret(copy_fs_errno(error)));
                return;
            }
            None => {
                ctx.set_return(errno_ret(EIO));
                return;
            }
        },
        _ => 0,
    };
    if whence == SEEK_DATA || whence == SEEK_HOLE {
        // `fs/read_write.c::must_set_pos`:
        //
        //   case SEEK_DATA: if ((u64)offset >= eof) return -ENXIO; break;
        //   case SEEK_HOLE: if ((u64)offset >= eof) return -ENXIO;
        //                   offset = eof; break;
        //
        // Note the UNSIGNED compare, so a negative offset is -ENXIO as well.
        // Every extent-mapping filesystem reports the same past-EOF answer.
        // Folding these into the -EINVAL of the SEEK_SET/CUR/END match below
        // (which has no arm for them) destroyed the distinction userspace
        // relies on: -EINVAL means "this kernel has no SEEK_DATA at all, use
        // a whole-file copy", while -ENXIO means "supported, and there is no
        // more data" — the loop-termination condition of a sparse copy.
        if (offset as u64) >= eof {
            ctx.set_return(errno_ret(ENXIO));
            return;
        }
        match poll_blocking(ops.seek(offset as u64, whence as u32)) {
            Some(Ok(new_off)) => {
                description.set_offset(new_off);
                ctx.set_return(SyscallReturn::ok(new_off));
                return;
            }
            // No extent map: fall through to the generic answer below.
            Some(Err(narf_filesystem::FsError::Unsupported)) | None => {}
            // A filesystem that DOES map extents and found no such
            // data/hole at or after `offset` is reporting end-of-data.
            Some(Err(_)) => {
                ctx.set_return(errno_ret(ENXIO));
                return;
            }
        }
        // Generic model: the whole file is data and the only hole is the
        // virtual one at EOF.
        let new_off = if whence == SEEK_HOLE {
            eof
        } else {
            offset as u64
        };
        description.set_offset(new_off);
        ctx.set_return(SyscallReturn::ok(new_off));
        return;
    }
    let outcome = {
        let base = match whence {
            SEEK_SET => 0i64,
            SEEK_CUR => current as i64,
            SEEK_END => eof as i64,
            _ => {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
        };
        let new_off = match base.checked_add(offset) {
            Some(v) if v >= 0 => v,
            _ => {
                ctx.set_return(errno_ret(EINVAL));
                return;
            }
        };
        description.set_offset(new_off as u64);
        SyscallReturn::ok(new_off as u64)
    };
    ctx.set_return(outcome);
}
