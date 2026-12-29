// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — fsx group, audit round 2.
//!
//! Additional regression pins for handler branches the first-pass
//! `abi_fsx_tests.rs` leaves uncovered:
//!   - xattr cores: EFAULT on a bad path/value pointer, EINVAL on an empty
//!     name in the get/list/remove cores, ERANGE on an undersized *get*
//!     buffer (the first file only pins ERANGE on the *list* path), and the
//!     XATTR_CREATE/XATTR_REPLACE flag branches (EEXIST / ENODATA).
//!   - name_to_handle_at: ENOENT (empty path), EFAULT (bad handle buf),
//!     EOVERFLOW (caller capacity smaller than the handle).
//!   - open_by_handle_at: EINVAL (right handle type, zero handle_bytes),
//!     EFAULT (unreadable handle pointer).
//!   - mount: bind-mount success path; -1 sentinel on an unreadable target.
//!   - new-mount-API: fsconfig ENODEV (un-buildable fsname) + tmpfs
//!     FSCONFIG_SET_STRING application; move_mount EINVAL (valid fd, relative target);
//!     open_tree ENOENT (absolute path, no mount); fspick EINVAL (relative);
//!     mount_setattr EINVAL on the size>64 upper bound.
//!
//! Shares the harness in [`crate::abi_test_support`]; every test drives
//! `kernel_syscall_entry` through a synthetic `AbiCtx`.

use crate::abi_test_support::*;

// Wire values not in the shared harness set.

// Linux setxattr flags.
const XATTR_CREATE: u64 = 1;
const XATTR_REPLACE: u64 = 2;

// new-mount-API fsconfig commands.
const FSCONFIG_SET_STRING: u64 = 1;
const FSCONFIG_CMD_CREATE: u64 = 6;
/// move_mount(2): the source is `from_dfd` itself (an fsmount/open_tree fd);
/// without it an empty or NULL `from_path` is -ENOENT / -EFAULT.
const MOVE_MOUNT_F_EMPTY_PATH: u64 = 0x0000_0004;

// Open a MemFs-backed file via the (linux-compat) open syscall.
fn open_memfs_fd(path: &[u8]) -> Result<u32, &'static str> {
    match call_open(path.as_ptr() as u64, 0) {
        Some(v) if v >= 0 => Ok(v as u32),
        _ => Err("open of seeded MemFs file should yield an fd"),
    }
}

// ── /proc/self/mountinfo: open/read reaches the live renderer ─────────
// systemd synchronously rescans this file after each mount helper exits. It
// is not enough for the userspace hook to format the right rows: the procfs
// pathname, open fd, and read syscall must deliver non-empty content at
// offset zero, including a mount that was just attached.
fn smoke_abi_fsx2_proc_self_mountinfo_reads_content() -> TestResult {
    with_setup(|| {
        const TARGET: &[u8] = b"/abi-mountinfo-live\0";
        let path = b"/proc/self/mountinfo\0";
        let fstype = b"tmpfs\0";
        let _mountinfo_hook = narf_filesystem::procfs::MountinfoHookGuard::install(
            crate::handlers::proc_ns_mountinfo,
        );
        narf_filesystem::procfs::install_mountinfo_generation_hook(
            crate::handlers::proc_ns_mountinfo_generation,
        );
        if !narf_filesystem::registry()
            .list()
            .iter()
            .any(|mount| mount == "/proc")
        {
            return Err("/proc mount vanished before mountinfo ABI test");
        }
        if mount_fstype(TARGET, fstype) != Some(0) {
            return Err("mountinfo setup mount failed");
        }
        let fd = match call(
            Syscall::Openat.raw(),
            a3((-100i64) as u64, path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            Some(-2) => return Err("open /proc/self/mountinfo returned ENOENT"),
            Some(-1) => return Err("open /proc/self/mountinfo returned the failure sentinel"),
            Some(_) => return Err("open /proc/self/mountinfo returned an unexpected errno"),
            None => return Err("open /proc/self/mountinfo did not return a Linux ABI result"),
        };
        let mut buf = [0u8; 4096];
        let read = call(
            Syscall::Read.raw(),
            a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd));
        let n = match read {
            Some(n) if n > 0 => n as usize,
            _ => return Err("read /proc/self/mountinfo returned no content"),
        };
        if core::str::from_utf8(&buf[..n])
            .ok()
            .is_some_and(|body| body.contains("/abi-mountinfo-live"))
        {
            Ok(())
        } else {
            Err("mountinfo read omitted the newly attached mount")
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_proc_self_mountinfo_reads_content
);

// Linux signals POLLPRI on an already-open mountinfo file whenever the
// caller's mount namespace changes. libmount (and therefore systemd) uses
// that edge to decide when it must rescan after a mount helper exits.
fn smoke_abi_fsx2_proc_mountinfo_pollpri_after_mount_change() -> TestResult {
    with_setup(|| {
        let path = b"/proc/self/mountinfo\0";
        let fstype = b"tmpfs\0";
        let target = b"/abi-mountinfo-poll-edge\0";
        let _mountinfo_hook = narf_filesystem::procfs::MountinfoHookGuard::install(
            crate::handlers::proc_ns_mountinfo,
        );
        narf_filesystem::procfs::install_mountinfo_generation_hook(
            crate::handlers::proc_ns_mountinfo_generation,
        );

        let fd = match call(
            Syscall::Openat.raw(),
            a3((-100i64) as u64, path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("open /proc/self/mountinfo before its change failed"),
        };
        let file = crate::fd::with_table(FAKE_TASK, |table| {
            table.get(fd).map(|entry| entry.ops.clone())
        })
        .flatten()
        .ok_or("mountinfo fd was not installed")?;
        let fresh = file.poll_readiness();
        if fresh & narf_filesystem::POLL_IN == 0 {
            return Err("a fresh mountinfo fd must report POLLIN");
        }
        if fresh & narf_filesystem::POLL_OUT != 0 {
            return Err("a fresh mountinfo fd must not report POLLOUT");
        }
        if fresh & narf_filesystem::POLL_PRI != 0 {
            return Err("a fresh mountinfo fd must not report a stale POLLPRI edge");
        }
        if mount_fstype(target, fstype) != Some(0) {
            return Err("mount change setup failed");
        }
        let changed = file.poll_readiness();
        if changed & (narf_filesystem::POLL_PRI | narf_filesystem::POLL_ERR)
            != narf_filesystem::POLL_PRI | narf_filesystem::POLL_ERR
        {
            return Err("mountinfo must report POLLPRI|POLLERR after a mount-table change");
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_proc_mountinfo_pollpri_after_mount_change
);

// A GLib mount monitor uses ppoll(POLLPRI) rather than epoll. Linux retires
// mountinfo's per-open namespace-change edge once that poll returns it; a
// permanent edge makes GLib issue zero-timeout polls and rescan the table in a
// tight loop.
fn smoke_abi_fsx2_proc_mountinfo_ppoll_retires_change_edge() -> TestResult {
    with_setup(|| {
        let path = b"/proc/self/mountinfo\0";
        let fstype = b"tmpfs\0";
        let target = b"/abi-mountinfo-ppoll-edge\0";
        let _mountinfo_hook = narf_filesystem::procfs::MountinfoHookGuard::install(
            crate::handlers::proc_ns_mountinfo,
        );
        narf_filesystem::procfs::install_mountinfo_generation_hook(
            crate::handlers::proc_ns_mountinfo_generation,
        );

        let fd = match call(
            Syscall::Openat.raw(),
            a3((-100i64) as u64, path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as i32,
            _ => return Err("open /proc/self/mountinfo for ppoll failed"),
        };
        if mount_fstype(target, fstype) != Some(0) {
            return Err("mount change setup failed");
        }

        let mut pollfd = [0u8; 8];
        pollfd[..4].copy_from_slice(&fd.to_ne_bytes());
        pollfd[4..6].copy_from_slice(&(narf_filesystem::POLL_PRI as u16).to_ne_bytes());
        let timeout = [0u64; 2];
        let first = call(
            Syscall::Ppoll.raw(),
            a4(pollfd.as_mut_ptr() as u64, 1, timeout.as_ptr() as u64, 0, 8),
        );
        let first_revents = u16::from_ne_bytes([pollfd[6], pollfd[7]]) as u32;
        if first != Some(1)
            || first_revents & (narf_filesystem::POLL_PRI | narf_filesystem::POLL_ERR)
                != narf_filesystem::POLL_PRI | narf_filesystem::POLL_ERR
        {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            return Err("ppoll must receive the mountinfo POLLPRI|POLLERR edge once");
        }

        pollfd[6..].fill(0);
        let second = call(
            Syscall::Ppoll.raw(),
            a4(pollfd.as_mut_ptr() as u64, 1, timeout.as_ptr() as u64, 0, 8),
        );
        let second_revents = u16::from_ne_bytes([pollfd[6], pollfd[7]]);
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        if second == Some(0) && second_revents == 0 {
            Ok(())
        } else {
            Err("ppoll must retire a delivered mountinfo namespace-change edge")
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_proc_mountinfo_ppoll_retires_change_edge
);

// libmount registers the already-open mountinfo file for EPOLLIN|EPOLLET,
// drains its initial readable event, then relies on Linux's unconditional
// POLLERR mount-change edge to re-wake the monitor after a mount helper exits.
// Exercise those exact flags through the syscall ABI rather than calling
// FileOps directly.
fn smoke_abi_fsx2_proc_mountinfo_libmount_epollet_after_mount_change() -> TestResult {
    with_setup(|| {
        let path = b"/proc/self/mountinfo\0";
        let fstype = b"tmpfs\0";
        let target = b"/abi-mountinfo-epoll-edge\0";
        let _mountinfo_hook = narf_filesystem::procfs::MountinfoHookGuard::install(
            crate::handlers::proc_ns_mountinfo,
        );
        narf_filesystem::procfs::install_mountinfo_generation_hook(
            crate::handlers::proc_ns_mountinfo_generation,
        );

        let mountinfo_fd = match call(
            Syscall::Openat.raw(),
            a3((-100i64) as u64, path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open /proc/self/mountinfo for epoll failed"),
        };
        let epfd = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("epoll_create1 failed"),
        };
        let mut interest = [0u8; 12];
        interest[..4]
            .copy_from_slice(&(crate::epoll::EPOLLIN | crate::epoll::EPOLLET).to_ne_bytes());
        interest[4..].copy_from_slice(&0x4d4f554e545f5052_u64.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            SyscallArgs {
                arg0: epfd,
                arg1: crate::epoll::EPOLL_CTL_ADD as u64,
                arg2: mountinfo_fd,
                arg3: interest.as_ptr() as u64,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("epoll_ctl(ADD, EPOLLIN|EPOLLET mountinfo) failed");
        }
        let mut events = [0u8; 12];
        let initial = call(
            Syscall::EpollWait.raw(),
            SyscallArgs {
                arg0: epfd,
                arg1: events.as_mut_ptr() as u64,
                arg2: 1,
                ..Default::default()
            },
        );
        let initial_mask = u32::from_ne_bytes(events[..4].try_into().unwrap());
        if initial != Some(1) || initial_mask & crate::epoll::EPOLLIN == 0 {
            return Err("libmount must receive mountinfo's initial EPOLLIN edge");
        }
        if call(
            Syscall::EpollWait.raw(),
            SyscallArgs {
                arg0: epfd,
                arg1: events.as_mut_ptr() as u64,
                arg2: 1,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("drained mountinfo EPOLLET monitor must be quiet before a change");
        }
        if mount_fstype(target, fstype) != Some(0) {
            return Err("mount change setup failed");
        }
        let ready = call(
            Syscall::EpollWait.raw(),
            SyscallArgs {
                arg0: epfd,
                arg1: events.as_mut_ptr() as u64,
                arg2: 1,
                ..Default::default()
            },
        );
        let event_mask = u32::from_ne_bytes(events[..4].try_into().unwrap());
        let _ = call(Syscall::Close.raw(), a0(epfd));
        let _ = call(Syscall::Close.raw(), a0(mountinfo_fd));
        if ready == Some(1) && event_mask & crate::epoll::EPOLLERR != 0 {
            Ok(())
        } else {
            Err("mountinfo generation change must re-wake libmount via EPOLLERR")
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_proc_mountinfo_libmount_epollet_after_mount_change
);

// systemd puts libmount's EPOLLIN|EPOLLET mountinfo monitor inside its
// manager epoll. A passive readiness query of that nested epoll must not
// consume the mountinfo change before libmount drains the inner epoll after
// SIGCHLD. This is the topology used by mount_sigchld_event().
fn smoke_abi_fsx2_proc_mountinfo_nested_epoll_preserves_change() -> TestResult {
    with_setup(|| {
        let path = b"/proc/self/mountinfo\0";
        let fstype = b"tmpfs\0";
        let target = b"/abi-mountinfo-nested-epoll-edge\0";
        let _mountinfo_hook = narf_filesystem::procfs::MountinfoHookGuard::install(
            crate::handlers::proc_ns_mountinfo,
        );
        narf_filesystem::procfs::install_mountinfo_generation_hook(
            crate::handlers::proc_ns_mountinfo_generation,
        );

        let mountinfo_fd = match call(
            Syscall::Openat.raw(),
            a3((-100i64) as u64, path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open /proc/self/mountinfo for nested epoll failed"),
        };
        let inner = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("inner epoll_create failed"),
        };
        let outer = match call(Syscall::EpollCreate.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("outer epoll_create failed"),
        };
        let mut mount_interest = [0u8; 12];
        mount_interest[..4]
            .copy_from_slice(&(crate::epoll::EPOLLIN | crate::epoll::EPOLLET).to_ne_bytes());
        mount_interest[4..].copy_from_slice(&0x4d4f554e545f4e53_u64.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            SyscallArgs {
                arg0: inner,
                arg1: crate::epoll::EPOLL_CTL_ADD as u64,
                arg2: mountinfo_fd,
                arg3: mount_interest.as_ptr() as u64,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("inner epoll_ctl(ADD, mountinfo) failed");
        }
        let mut outer_interest = [0u8; 12];
        outer_interest[..4].copy_from_slice(&crate::epoll::EPOLLIN.to_ne_bytes());
        outer_interest[4..].copy_from_slice(&0x4d4f554e545f4f55_u64.to_ne_bytes());
        if call(
            Syscall::EpollCtl.raw(),
            SyscallArgs {
                arg0: outer,
                arg1: crate::epoll::EPOLL_CTL_ADD as u64,
                arg2: inner,
                arg3: outer_interest.as_ptr() as u64,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("outer epoll_ctl(ADD, libmount monitor) failed");
        }
        let mut events = [0u8; 12];
        // libmount drains the ordinary initial EPOLLIN edge before the
        // manager begins its event loop.
        if call(
            Syscall::EpollWait.raw(),
            SyscallArgs {
                arg0: inner,
                arg1: events.as_mut_ptr() as u64,
                arg2: 1,
                ..Default::default()
            },
        ) != Some(1)
        {
            return Err("inner mountinfo monitor must receive its initial edge");
        }
        if mount_fstype(target, fstype) != Some(0) {
            return Err("nested epoll mount change setup failed");
        }
        let outer_ready = call(
            Syscall::EpollWait.raw(),
            SyscallArgs {
                arg0: outer,
                arg1: events.as_mut_ptr() as u64,
                arg2: 1,
                ..Default::default()
            },
        );
        let outer_mask = u32::from_ne_bytes(events[..4].try_into().unwrap());
        let inner_ready = call(
            Syscall::EpollWait.raw(),
            SyscallArgs {
                arg0: inner,
                arg1: events.as_mut_ptr() as u64,
                arg2: 1,
                ..Default::default()
            },
        );
        let inner_mask = u32::from_ne_bytes(events[..4].try_into().unwrap());
        let _ = call(Syscall::Close.raw(), a0(outer));
        let _ = call(Syscall::Close.raw(), a0(inner));
        let _ = call(Syscall::Close.raw(), a0(mountinfo_fd));
        if outer_ready == Some(1)
            && outer_mask & crate::epoll::EPOLLIN != 0
            && inner_ready == Some(1)
            && inner_mask & crate::epoll::EPOLLERR != 0
        {
            Ok(())
        } else {
            Err("nested epoll probe must leave the mountinfo change for libmount to drain")
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_proc_mountinfo_nested_epoll_preserves_change
);

// ── setxattr: EFAULT on a NULL path pointer ───────────────────────────
//
// sys_setxattr → xattr_user_path(arg0); a 0/zero pointer yields None →
// the handler's second branch: ok(-EFAULT). The first file only pins the
// EINVAL (empty-name) core branch and the 0 success branch.

fn smoke_abi_fsx2_setxattr_efault_neg() -> TestResult {
    with_setup(|| {
        let name = b"user.k\0";
        let val = b"v";
        let args = SyscallArgs {
            arg0: 0, // bad path pointer → xattr_user_path None
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Setxattr.raw(), args) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("setxattr with a NULL path pointer must return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_setxattr_efault_neg);

// ── setxattr: EFAULT on a bad value pointer (size > 0) ────────────────
//
// xattr_set_core: name is valid, size != 0, so copy_from_user_vec(arg2)
// runs; a bogus value pointer fails → ok(-EFAULT).

fn smoke_abi_fsx2_setxattr_value_efault_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("vf", b"hi")], || {
        let path = b"/abi/vf\0";
        let name = b"user.vf\0";
        let args = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: 0x0001_0000_0000_0000, // unmapped value pointer
            arg3: 8,                     // size != 0 forces the copy
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Setxattr.raw(), args) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("setxattr with a bad value pointer (size>0) must return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_setxattr_value_efault_neg);

// ── setxattr: XATTR_REPLACE on a missing attribute → ENODATA ──────────
//
// xattr_set_core flag branch: flags & XATTR_REPLACE && !exists → ok(-ENODATA).

fn smoke_abi_fsx2_setxattr_replace_missing_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("repl", b"hi")], || {
        let path = b"/abi/repl\0";
        let name = b"user.repl\0";
        let val = b"v";
        let args = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: XATTR_REPLACE,
            ..Default::default()
        };
        match call(Syscall::Setxattr.raw(), args) {
            Some(v) if v == ENODATA => Ok(()),
            _ => Err("setxattr XATTR_REPLACE of an unset attribute must return -ENODATA"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_setxattr_replace_missing_neg);

// ── setxattr: XATTR_CREATE on an existing attribute → EEXIST ──────────
//
// Seed once, then re-set with XATTR_CREATE: flags & XATTR_CREATE && exists
// → ok(-EEXIST). This is the positive-feature path for the create flag.

fn smoke_abi_fsx2_setxattr_create_exists_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("cre", b"hi")], || {
        let path = b"/abi/cre\0";
        let name = b"user.cre\0";
        let val = b"v";
        let seed = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), seed) != Some(0) {
            return Err("seed setxattr failed");
        }
        let again = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: XATTR_CREATE,
            ..Default::default()
        };
        match call(Syscall::Setxattr.raw(), again) {
            Some(v) if v == EEXIST => Ok(()),
            _ => Err("setxattr XATTR_CREATE on an existing attribute must return -EEXIST"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_setxattr_create_exists_pos);

// ── getxattr: ERANGE on an undersized destination buffer ──────────────
//
// xattr_get_core: name valid, value present, size != 0 but size < value.len()
// → ok(-ERANGE). The first file only pins getxattr(size=0) and the missing
// (ENODATA) case; ERANGE on the *value* buffer is unhit there.

fn smoke_abi_fsx2_getxattr_erange_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("ge", b"hi")], || {
        let path = b"/abi/ge\0";
        let name = b"user.ge\0";
        let val = b"abcdefgh"; // 8 bytes
        let sargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), sargs) != Some(0) {
            return Err("seed setxattr failed");
        }
        let mut buf = [0u8; 4];
        let gargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: buf.as_mut_ptr() as u64,
            arg3: 4, // < 8 → ERANGE
            ..Default::default()
        };
        match call(Syscall::Getxattr.raw(), gargs) {
            Some(v) if v == ERANGE => Ok(()),
            _ => Err("getxattr with an undersized value buffer must return -ERANGE"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_getxattr_erange_neg);

// ── getxattr: full copy-out success path ──────────────────────────────
//
// size >= value.len() drives the copy_to_user branch and returns the value
// length. The first file only exercises getxattr(size=0) (length probe).

fn smoke_abi_fsx2_getxattr_copyout_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("gc", b"hi")], || {
        let path = b"/abi/gc\0";
        let name = b"user.gc\0";
        let val = b"wxyz"; // 4 bytes
        let sargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), sargs) != Some(0) {
            return Err("seed setxattr failed");
        }
        let mut buf = [0u8; 8];
        let gargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: buf.as_mut_ptr() as u64,
            arg3: 8, // >= 4 → copy out, return len
            ..Default::default()
        };
        match call(Syscall::Getxattr.raw(), gargs) {
            Some(v) if v == val.len() as i64 && &buf[..4] == val => Ok(()),
            _ => Err("getxattr(size>=len) should copy the value and return its length"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_getxattr_copyout_pos);

// ── getxattr: ERANGE on an empty name ─────────────────────────────────
//
// xattr_get_core rejects an empty name before any lookup. Distinct from the
// first file's getxattr ENODATA (unset attribute) case.
// An empty xattr name is -ERANGE, not -EINVAL: `fs/xattr.c`'s
// `import_xattr_name` takes the `error == 0` arm of
// `if (error == 0 || error == sizeof(kname->name)) return -ERANGE;`.

fn smoke_abi_fsx2_getxattr_emptyname_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("gn", b"hi")], || {
        let path = b"/abi/gn\0";
        let name = b"\0"; // empty → ERANGE
        let gargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: 0,
            arg3: 0,
            ..Default::default()
        };
        match call(Syscall::Getxattr.raw(), gargs) {
            Some(v) if v == ERANGE => Ok(()),
            _ => Err("getxattr with an empty name must return -ERANGE"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_getxattr_emptyname_neg);

// ── listxattr: full copy-out success path ─────────────────────────────
//
// size >= names.len() drives the copy_to_user branch in xattr_list_core and
// returns the list length with the buffer populated. The first file only
// pins listxattr(size=0) and the ERANGE case.

fn smoke_abi_fsx2_listxattr_copyout_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("lc", b"hi")], || {
        let path = b"/abi/lc\0";
        let name = b"user.lc\0"; // "user.lc\0" = 8 bytes
        let val = b"v";
        let sargs = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), sargs) != Some(0) {
            return Err("seed setxattr failed");
        }
        let mut buf = [0u8; 16];
        let largs = a2(path.as_ptr() as u64, buf.as_mut_ptr() as u64, 16);
        match call(Syscall::Listxattr.raw(), largs) {
            Some(8) if &buf[..8] == b"user.lc\0" => Ok(()),
            _ => Err("listxattr(size>=len) should copy the name list and return its length"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_listxattr_copyout_pos);

// ── listxattr: empty list (no attrs) → 0 ──────────────────────────────
//
// A path with no stored attributes yields an empty name list; size=0 returns
// 0 (not an error). Pins the "names empty, size 0" exit.

fn smoke_abi_fsx2_listxattr_empty_pos() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("empty-list", b"hi")], || {
        let path = b"/abi/empty-list\0";
        let largs = a2(path.as_ptr() as u64, 0, 0);
        match call(Syscall::Listxattr.raw(), largs) {
            Some(0) => Ok(()),
            _ => Err("listxattr(size=0) of a path with no attrs should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_listxattr_empty_pos);

// ── removexattr: ERANGE on an empty name ──────────────────────────────
//
// xattr_remove_core rejects an empty name. The first file pins removexattr
// ENODATA (unset attribute) but not the empty-name branch.
// An empty xattr name is -ERANGE, not -EINVAL: `fs/xattr.c`'s
// `import_xattr_name` takes the `error == 0` arm of
// `if (error == 0 || error == sizeof(kname->name)) return -ERANGE;`.

fn smoke_abi_fsx2_removexattr_emptyname_neg() -> TestResult {
    // xattr calls on a missing path are -ENOENT (`filename_lookup`),
    // so the named inode has to exist.
    with_memfs("/abi", "abi", &[("rn", b"hi")], || {
        let path = b"/abi/rn\0";
        let name = b"\0"; // empty → ERANGE
        let rargs = a1(path.as_ptr() as u64, name.as_ptr() as u64);
        match call(Syscall::Removexattr.raw(), rargs) {
            Some(v) if v == ERANGE => Ok(()),
            _ => Err("removexattr with an empty name must return -ERANGE"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_removexattr_emptyname_neg);

// ── fgetxattr: ERANGE on an undersized fd-keyed buffer ────────────────
//
// fd-keyed get core hits the same ERANGE branch; the first file only pins
// fgetxattr(size=0) and the EBADF case.

fn smoke_abi_fsx2_fgetxattr_erange_neg() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let fd = open_memfs_fd(b"/abi/f\0")?;
        let name = b"user.fe\0";
        let val = b"longvalue"; // 9 bytes
        let sargs = SyscallArgs {
            arg0: fd as u64,
            arg1: name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Fsetxattr.raw(), sargs) != Some(0) {
            return Err("seed fsetxattr failed");
        }
        let mut buf = [0u8; 4];
        let gargs = SyscallArgs {
            arg0: fd as u64,
            arg1: name.as_ptr() as u64,
            arg2: buf.as_mut_ptr() as u64,
            arg3: 4, // < 9 → ERANGE
            ..Default::default()
        };
        match call(Syscall::Fgetxattr.raw(), gargs) {
            Some(v) if v == ERANGE => Ok(()),
            _ => Err("fgetxattr with an undersized buffer must return -ERANGE"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_fgetxattr_erange_neg);

// ── name_to_handle_at: an empty path ─────────────────────────────────
//
// Without AT_EMPTY_PATH, `user_path_at` -> `getname` refuses "" with
// -ENOENT, as for every path syscall (NARF used to answer -EINVAL, which
// blames the flags). With AT_EMPTY_PATH the dirfd itself is encoded, so a
// closed dirfd is -EBADF. The smoke keeps its historical name.

fn smoke_abi_fsx2_name_to_handle_at_einval_neg() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        const AT_EMPTY_PATH: u64 = 0x1000;
        let path = b"\0"; // empty
        let mut hbuf = [0u8; 64];
        hbuf[0..4].copy_from_slice(&32u32.to_ne_bytes());
        let args = a3(0, path.as_ptr() as u64, hbuf.as_mut_ptr() as u64, 0);
        match call(Syscall::NameToHandleAt.raw(), args) {
            Some(v) if v == ENOENT => {}
            _ => return Err("name_to_handle_at with an empty path must return -ENOENT"),
        }
        let args = a4(
            9999,
            path.as_ptr() as u64,
            hbuf.as_mut_ptr() as u64,
            0,
            AT_EMPTY_PATH,
        );
        match call(Syscall::NameToHandleAt.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("name_to_handle_at(closed fd, \"\", AT_EMPTY_PATH) must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_name_to_handle_at_einval_neg);

// ── name_to_handle_at: EOVERFLOW when the handle does not fit ─────────
//
// `do_sys_name_to_handle`: a buffer that is too small gets the size of the
// handle and FILEID_INVALID with -EOVERFLOW, and one of that size is enough. The
// mount id is told in both cases.
// Eight bytes hold a handle of cgroupfs, which is the inode number alone
// (smoke_abi_fsx_name_to_handle_at_cgroup_dir_id), but none of tmpfs, which has
// a generation too.

fn smoke_abi_fsx2_name_to_handle_at_overflow_neg() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        const FILEID_INVALID: u32 = 0xff;
        let path = b"/abi/f\0";
        let encode = |room: u32| {
            let mut handle = [0u8; 8 + 128];
            handle[0..4].copy_from_slice(&room.to_ne_bytes());
            let mut mount_id = [0u8; 4];
            let args = a3(
                0,
                path.as_ptr() as u64,
                handle.as_mut_ptr() as u64,
                mount_id.as_mut_ptr() as u64,
            );
            let result = call(Syscall::NameToHandleAt.raw(), args);
            let result = result.filter(|_| i32::from_ne_bytes(mount_id) > 0);
            let word = |at: usize| u32::from_ne_bytes(handle[at..at + 4].try_into().unwrap());
            (result, word(0), word(4))
        };
        for room in [2, 8] {
            let (result, needed, kind) = encode(room);
            if result != Some(EOVERFLOW) {
                return Err("want -EOVERFLOW and the mount id for a handle that does not fit");
            }
            if needed <= room || kind != FILEID_INVALID {
                return Err("name_to_handle_at EOVERFLOW should report the required size");
            }
            let (result, size, kind) = encode(needed);
            if (result, size) != (Some(0), needed) || kind == FILEID_INVALID {
                return Err("a buffer of the size that name_to_handle_at asked for did not do");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_name_to_handle_at_overflow_neg);

// ── open(O_WRONLY) then fcntl(F_GETFL) reports the access mode ─────────
//
// glibc's fdopen(fd, "w") reads the fd's access mode via F_GETFL and
// rejects the stream with EINVAL unless it matches the requested mode.
// systemd fdopens a cgroup.procs it opened O_WRONLY, so the fd must
// report O_WRONLY (not just the settable status-flag bits).
fn smoke_abi_fsx2_open_wronly_fgetfl_access_mode() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        const O_WRONLY: u64 = 1;
        const F_GETFL: u64 = 3;
        const O_ACCMODE: u64 = 3;
        let path = b"/abi/f\0";
        let fd = match call_open(path.as_ptr() as u64, O_WRONLY) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("open O_WRONLY of a seeded MemFs file failed"),
        };
        match call(Syscall::Fcntl.raw(), a2(fd, F_GETFL, 0)) {
            Some(fl) if (fl as u64 & O_ACCMODE) == O_WRONLY => Ok(()),
            _ => Err("F_GETFL did not report the O_WRONLY access mode"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_open_wronly_fgetfl_access_mode);

// ── memfd_create returns an O_RDWR fd (F_GETFL access mode) ────────────
//
// Linux memfd_create(2) always hands back a read+write fd. glibc/musl
// fdopen(fd, "w+") reads F_GETFL and rejects the stream with EINVAL
// unless the access mode is O_RDWR. systemd 257 serializes sd-executor
// state to a memfd it then fdopens "w+", so the fd must report O_RDWR.
fn smoke_abi_fsx2_memfd_create_fgetfl_rdwr() -> TestResult {
    with_setup(|| {
        const F_GETFL: u64 = 3;
        const O_ACCMODE: u64 = 3;
        const O_RDWR: u64 = 2;
        let name = b"abi-memfd\0";
        let fd = match call(Syscall::MemfdCreate.raw(), a1(name.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("memfd_create failed"),
        };
        match call(Syscall::Fcntl.raw(), a2(fd, F_GETFL, 0)) {
            Some(fl) if (fl as u64 & O_ACCMODE) == O_RDWR => Ok(()),
            _ => Err("memfd_create fd did not report the O_RDWR access mode"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_memfd_create_fgetfl_rdwr);

// ── name_to_handle_at: EFAULT on an unreadable handle buffer ──────────
//
// Existing path, but arg2 (the handle buffer whose first u32 is read) is
// unmapped → copy_from_user fails → -EFAULT.

fn smoke_abi_fsx2_name_to_handle_at_efault_neg() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let path = b"/abi/f\0";
        let args = a3(0, path.as_ptr() as u64, 0x0001_0000_0000_0000, 0);
        match call(Syscall::NameToHandleAt.raw(), args) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("name_to_handle_at with an unreadable handle buffer must return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_name_to_handle_at_efault_neg);

// ── name_to_handle_at: EFAULT without a place for the mount id ────────
//
// `do_sys_name_to_handle` writes the mount id with put_user and has no case for a
// null pointer, so that is -EFAULT like every pointer that does not lead to memory,
// and the handle is not written then. It comes before the -EOVERFLOW of a handle
// that does not fit.

fn smoke_abi_fsx2_name_to_handle_at_mount_id_efault_neg() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let path = b"/abi/f\0";
        for mount_id in [0, 0x0001_0000_0000_0000] {
            for room in [2u32, 128] {
                let mut handle = [0u8; 8 + 128];
                handle[0..4].copy_from_slice(&room.to_ne_bytes());
                let before = handle;
                let args = a3(
                    0,
                    path.as_ptr() as u64,
                    handle.as_mut_ptr() as u64,
                    mount_id,
                );
                if call(Syscall::NameToHandleAt.raw(), args) != Some(EFAULT) {
                    return Err("want -EFAULT when the mount id cannot be written");
                }
                if handle != before {
                    return Err("name_to_handle_at wrote a handle after the mount id faulted");
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_name_to_handle_at_mount_id_efault_neg
);

// ── open_by_handle_at: EINVAL on zero handle_bytes (right type) ───────
//
// htype is one that name_to_handle_at gives, but handle_bytes == 0 → -EINVAL. The
// first file pins ESTALE (wrong type) and the success path, not this branch.
// The correct handle type is whatever name_to_handle_at stamps, so we mint a
// real header first then zero its handle_bytes field.

fn smoke_abi_fsx2_open_by_handle_at_einval_neg() -> TestResult {
    with_memfs("/abi", "abi", &[("f", b"hi")], || {
        let path = b"/abi/f\0";
        let mut hbuf = [0u8; 64];
        hbuf[0..4].copy_from_slice(&56u32.to_ne_bytes());
        let mut mount_id = 0i32;
        let nargs = a3(
            0,
            path.as_ptr() as u64,
            hbuf.as_mut_ptr() as u64,
            &mut mount_id as *mut i32 as u64,
        );
        if call(Syscall::NameToHandleAt.raw(), nargs) != Some(0) {
            return Err("name_to_handle_at setup failed");
        }
        // Keep the (correct) handle_type at bytes 4..8, zero handle_bytes.
        hbuf[0..4].copy_from_slice(&0u32.to_ne_bytes());
        let oargs = a2(0, hbuf.as_ptr() as u64, 0);
        match call(Syscall::OpenByHandleAt.raw(), oargs) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("open_by_handle_at with zero handle_bytes must return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_open_by_handle_at_einval_neg);

// ── open_by_handle_at: EFAULT on an unreadable handle pointer ─────────
//
// arg1 unmapped → the 8-byte header copy_from_user fails → -EFAULT.

fn smoke_abi_fsx2_open_by_handle_at_efault_neg() -> TestResult {
    with_setup(|| {
        let oargs = a2(0, 0x0001_0000_0000_0000, 0);
        match call(Syscall::OpenByHandleAt.raw(), oargs) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("open_by_handle_at with an unreadable handle pointer must return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_open_by_handle_at_efault_neg);

// ── mount: bind-mount success path ────────────────────────────────────
//
// fstype=="bind" routes to registry().bind_mount(source, target). Bind a
// freshly-mounted tmpfs onto a second path. The first file only covers the
// tmpfs and block-device branches.

fn smoke_abi_fsx2_mount_bind_pos() -> TestResult {
    with_setup(|| {
        // Seed a real source mount so bind_mount has something to clone.
        // Linux mount(2) ABI: (source, target, fstype, flags, data), NUL-term.
        let src_source = b"none\0";
        let src_target = b"/abi-bind-src\0";
        let tmpfs = b"tmpfs\0";
        let margs = SyscallArgs {
            arg0: src_source.as_ptr() as u64,
            arg1: src_target.as_ptr() as u64,
            arg2: tmpfs.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), margs) != Some(0) {
            return Err("source tmpfs setup mount failed");
        }
        // Now bind /abi-bind-src → /abi-bind-dst.
        let target = b"/abi-bind-dst\0";
        let fstype = b"bind\0";
        let args = SyscallArgs {
            arg0: src_target.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("bind mount of an existing source onto a fresh target should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/mount", smoke_abi_fsx2_mount_bind_pos);

fn smoke_abi_fsx2_mount_bind_subdir_pos() -> TestResult {
    with_setup(|| {
        let src_source = b"none\0";
        let src_target = b"/abi-bind-tree\0";
        let tmpfs = b"tmpfs\0";
        let margs = SyscallArgs {
            arg0: src_source.as_ptr() as u64,
            arg1: src_target.as_ptr() as u64,
            arg2: tmpfs.as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), margs) != Some(0) {
            return Err("subdirectory bind source mount failed");
        }
        let subdir = b"/abi-bind-tree/subdir\0";
        let mkdir = a2(subdir.as_ptr() as u64, 0o755, 0);
        if call(Syscall::Mkdir.raw(), mkdir) != Some(0) {
            return Err("subdirectory bind source mkdir failed");
        }
        let target = b"/abi-bind-subdir-dst\0";
        const MS_BIND: u64 = 1 << 12;
        let bind = SyscallArgs {
            arg0: subdir.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: 0,
            arg3: MS_BIND,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), bind) {
            Some(0) => Ok(()),
            _ => Err("bind mount of an ordinary subdirectory must return 0"),
        }
    })
}
kernel_test_in!("syscall_abi/mount", smoke_abi_fsx2_mount_bind_subdir_pos);

// mount(2) looks its target up with `user_path_at(AT_FDCWD, ...)` and a bind
// source with `kern_path`: relative names start at the working directory.
// bubblewrap's root setup is exactly this sequence — `chdir(base)`,
// `mkdir("newroot")`, `mount("newroot", "newroot", NULL, MS_BIND | MS_REC)` —
// and NARF resolved "newroot" as "/newroot" and returned ENOENT.
fn smoke_abi_fsx2_mount_bind_relative_to_cwd_pos() -> TestResult {
    with_setup(|| {
        const MS_BIND: u64 = 1 << 12;
        const MS_REC: u64 = 1 << 14;
        let none = b"none\0";
        let base = b"/abi-relmnt-base\0";
        let tmpfs = b"tmpfs\0";
        if call(
            Syscall::Mount.raw(),
            SyscallArgs {
                arg0: none.as_ptr() as u64,
                arg1: base.as_ptr() as u64,
                arg2: tmpfs.as_ptr() as u64,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("base tmpfs mount failed");
        }
        let root = b"/\0";
        let result = (|| {
            if call(Syscall::Chdir.raw(), a0(base.as_ptr() as u64)) != Some(0) {
                return Err("chdir into the base mount failed");
            }
            let newroot_abs = b"/abi-relmnt-base/newroot\0";
            if call(
                Syscall::Mkdir.raw(),
                a2(newroot_abs.as_ptr() as u64, 0o755, 0),
            ) != Some(0)
            {
                return Err("mkdir newroot failed");
            }
            let newroot = b"newroot\0";
            let bind = SyscallArgs {
                arg0: newroot.as_ptr() as u64,
                arg1: newroot.as_ptr() as u64,
                arg2: 0,
                arg3: MS_BIND | MS_REC,
                ..Default::default()
            };
            match call(Syscall::Mount.raw(), bind) {
                Some(0) => {}
                Some(v) if v == ENOENT => {
                    return Err("relative bind mount ignored the working directory (ENOENT)")
                }
                _ => return Err("relative bind mount in the cwd must return 0"),
            }
            // A relative name with nothing behind it is still -ENOENT.
            let missing = b"abi-relmnt-missing\0";
            let bad = SyscallArgs {
                arg0: newroot.as_ptr() as u64,
                arg1: missing.as_ptr() as u64,
                arg2: 0,
                arg3: MS_BIND,
                ..Default::default()
            };
            if call(Syscall::Mount.raw(), bad) != Some(ENOENT) {
                return Err("bind onto a missing relative target must be ENOENT");
            }
            let _ = call(Syscall::Umount2.raw(), a1(newroot_abs.as_ptr() as u64, 0));
            Ok(())
        })();
        let _ = call(Syscall::Chdir.raw(), a0(root.as_ptr() as u64));
        let _ = call(Syscall::Umount2.raw(), a1(base.as_ptr() as u64, 0));
        result
    })
}
kernel_test_in!(
    "syscall_abi/mount",
    smoke_abi_fsx2_mount_bind_relative_to_cwd_pos
);

// mount(2) resolves both source and target symlinks before attaching a bind
// mount. Fedora's /var/mail -> spool/mail exercises this during the
// accounts-daemon sandbox setup: binding the symlink inode would make it a
// file-rooted mount and later namespace operations fail with EINVAL.
fn smoke_abi_fsx2_mount_bind_symlink_directory_pos() -> TestResult {
    with_setup(|| {
        let source = b"none\0";
        let root = b"/abi-bind-symlink\0";
        let tmpfs = b"tmpfs\0";
        let mount = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: root.as_ptr() as u64,
            arg2: tmpfs.as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), mount) != Some(0) {
            return Err("symlink-bind source tmpfs setup mount failed");
        }

        let actual = b"/abi-bind-symlink/spool\0";
        if call(Syscall::Mkdir.raw(), a2(actual.as_ptr() as u64, 0o755, 0)) != Some(0) {
            return Err("symlink-bind destination directory creation failed");
        }
        let target = b"spool\0";
        let link = b"/abi-bind-symlink/mail\0";
        if call_symlink(target.as_ptr() as u64, link.as_ptr() as u64) != Some(0) {
            return Err("symlink-bind source symlink creation failed");
        }

        const MS_BIND: u64 = 1 << 12;
        let bind = SyscallArgs {
            arg0: link.as_ptr() as u64,
            arg1: link.as_ptr() as u64,
            arg2: 0,
            arg3: MS_BIND,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), bind) != Some(0) {
            return Err("bind mount through a directory symlink must succeed");
        }

        let canonical_is_dir = narf_filesystem::registry()
            .with_mount("/abi-bind-symlink/spool", |fs| fs.root_file().is_none())
            .unwrap_or(false);
        let raw_symlink_was_not_mounted = !narf_filesystem::registry()
            .list()
            .iter()
            .any(|path| path == "/abi-bind-symlink/mail");
        // These mounts live in the global registry in this ABI smoke. Pop
        // them before returning so later tests start from the documented
        // empty mount view.
        let _ = call(Syscall::Umount2.raw(), a1(actual.as_ptr() as u64, 0));
        let _ = call(Syscall::Umount2.raw(), a1(link.as_ptr() as u64, 0));
        let _ = call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, 0));
        if canonical_is_dir && raw_symlink_was_not_mounted {
            Ok(())
        } else {
            Err("bind mount must attach at the directory resolved through source and target symlinks")
        }
    })
}
kernel_test_in!(
    "syscall_abi/mount",
    smoke_abi_fsx2_mount_bind_symlink_directory_pos
);

// openat/chdir must follow a final symlink whose ABSOLUTE target lands in a
// DIFFERENT mount. `resolve_vfs_symlink_path`'s fast walk stays inside one
// mount, so a symlink here forces the slow per-prefix loop, which re-roots
// the absolute target and re-selects the covering mount — crossing the
// boundary. The fast path must NOT swallow the symlink and leave the path
// pointing inside the source mount.
fn smoke_abi_path_openat_absolute_symlink_crosses_mount() -> TestResult {
    with_setup(|| {
        // Two independent tmpfs mounts.
        let src = b"/abi-xmnt-src\0";
        let dst = b"/abi-xmnt-dst\0";
        let tmpfs = b"tmpfs\0";
        let none = b"none\0";
        for root in [src.as_slice(), dst.as_slice()] {
            let mount = SyscallArgs {
                arg0: none.as_ptr() as u64,
                arg1: root.as_ptr() as u64,
                arg2: tmpfs.as_ptr() as u64,
                ..Default::default()
            };
            if call(Syscall::Mount.raw(), mount) != Some(0) {
                return Err("cross-mount setup tmpfs mount failed");
            }
        }

        // Target directory in the DESTINATION mount.
        let target = b"/abi-xmnt-dst/target\0";
        if call(Syscall::Mkdir.raw(), a2(target.as_ptr() as u64, 0o755, 0)) != Some(0) {
            return Err("cross-mount target dir creation failed");
        }

        // Absolute symlink in the SOURCE mount pointing into the dst mount.
        let link = b"/abi-xmnt-src/link\0";
        if call_symlink(target.as_ptr() as u64, link.as_ptr() as u64) != Some(0) {
            return Err("cross-mount symlink creation failed");
        }

        // chdir(link) follows the final symlink across the mount boundary;
        // it must land on the real directory in the destination mount.
        let followed = call(Syscall::Chdir.raw(), a0(link.as_ptr() as u64)) == Some(0);
        let root = b"/\0";
        let _ = call(Syscall::Chdir.raw(), a0(root.as_ptr() as u64));

        // Teardown mounts before returning.
        let _ = call(Syscall::Umount2.raw(), a1(link.as_ptr() as u64, 0));
        let _ = call(Syscall::Umount2.raw(), a1(target.as_ptr() as u64, 0));
        let _ = call(Syscall::Umount2.raw(), a1(dst.as_ptr() as u64, 0));
        let _ = call(Syscall::Umount2.raw(), a1(src.as_ptr() as u64, 0));

        if followed {
            Ok(())
        } else {
            Err("chdir must follow an absolute symlink that crosses into another mount")
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_path_openat_absolute_symlink_crosses_mount
);

/// `do_readlinkat` takes any positive `int bufsiz`; `readlink_copy` writes
/// `min(strlen(target), bufsiz)` bytes and nothing behind them.
fn smoke_abi_fsx2_readlink_takes_any_bufsiz() -> TestResult {
    with_memfs("/rlbuf", "rlbuf", &[("target", b"hi")], || {
        let target = b"/rlbuf/target\0";
        let link = b"/rlbuf/link\0";
        if call_symlink(target.as_ptr() as u64, link.as_ptr() as u64) != Some(0) {
            return Err("symlink setup should succeed");
        }
        let text = &target[..target.len() - 1];
        for (bufsiz, want) in [
            (i32::MAX as u64, text.len()),
            (4096, text.len()),
            (text.len() as u64, text.len()),
            (5, 5),
        ] {
            let mut buf = [0xAAu8; 64];
            let got = call_readlink(link.as_ptr() as u64, buf.as_mut_ptr() as u64, bufsiz);
            if got != Some(want as i64) || buf[..want] != text[..want] {
                return Err("readlink did not return min(target, bufsiz) bytes of the target");
            }
            if buf[want..].iter().any(|&b| b != 0xAA) {
                return Err("readlink wrote past the bytes it returned");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_readlink_takes_any_bufsiz);

fn smoke_abi_fsx2_mount_bind_file_to_self_pos() -> TestResult {
    with_memfs(
        "/abi-self-bind",
        "self-bind",
        &[("control", b"value")],
        || {
            let path = b"/abi-self-bind/control\0";
            const MS_BIND: u64 = 1 << 12;
            let bind = SyscallArgs {
                arg0: path.as_ptr() as u64,
                arg1: path.as_ptr() as u64,
                arg2: 0,
                arg3: MS_BIND,
                ..Default::default()
            };
            match call(Syscall::Mount.raw(), bind) {
                Some(0) => Ok(()),
                _ => Err("bind-mounting a live file onto itself should succeed"),
            }
        },
    )
}
kernel_test_in!(
    "syscall_abi/mount",
    smoke_abi_fsx2_mount_bind_file_to_self_pos
);

fn smoke_abi_fsx2_mount_bind_proc_file_alias_pos() -> TestResult {
    with_setup(|| {
        // systemd constructs service namespaces under a staging procfs mount,
        // then protects individual controls by binding them onto the matching
        // file in the visible /proc mount.
        narf_filesystem::procfs::sys_kernel::register_all();
        let source = b"proc\0";
        let staging = b"/abi-proc-staging\0";
        let procfs = b"proc\0";
        let mount = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: staging.as_ptr() as u64,
            arg2: procfs.as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), mount) != Some(0) {
            return Err("staging procfs mount failed");
        }

        let staged_file = b"/abi-proc-staging/sys/kernel/domainname\0";
        let visible_file = b"/proc/sys/kernel/domainname\0";
        const MS_BIND: u64 = 1 << 12;
        let bind = SyscallArgs {
            arg0: staged_file.as_ptr() as u64,
            arg1: visible_file.as_ptr() as u64,
            arg2: 0,
            arg3: MS_BIND,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), bind) {
            Some(0) => Ok(()),
            _ => Err("same procfs file through two mountpoints must bind successfully"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/mount",
    smoke_abi_fsx2_mount_bind_proc_file_alias_pos
);

fn smoke_abi_fsx2_mount_bind_remount_private_file_pos() -> TestResult {
    // The root and the staging mountpoint are the test's own: mount(2) of a
    // missing target is -ENOENT (`user_path_at`), and the case used to lean
    // on whatever earlier test in the shared image happened to leave a
    // resolvable directory there — so it passed or failed on registration
    // order alone.
    with_memfs("/abi-private-root", "abi-private-root", &[], || {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MS_RDONLY: u64 = 1;
        const MS_REMOUNT: u64 = 1 << 5;
        const MS_BIND: u64 = 1 << 12;

        if call_mkdir(c"/abi-private-root/abi-private-proc".as_ptr() as u64, 0o755) != Some(0) {
            return Err("staging mountpoint mkdir failed");
        }
        let result = (|| {
            // Direct PID 1 runs with its root published at /mnt. Exercise
            // the same root-relative paths that systemd hands to mount(2),
            // while the mount namespace stores the resolved host paths.
            if !crate::handlers::install_root_dir(FAKE_TASK, "/abi-private-root") {
                return Err("test root installation failed");
            }
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("private mount namespace setup failed");
            }
            narf_filesystem::procfs::sys_kernel::register_all();
            let source = b"proc\0";
            let staging = b"/abi-private-proc\0";
            let procfs = b"proc\0";
            let mount = SyscallArgs {
                arg0: source.as_ptr() as u64,
                arg1: staging.as_ptr() as u64,
                arg2: procfs.as_ptr() as u64,
                ..Default::default()
            };
            if call(Syscall::Mount.raw(), mount) != Some(0) {
                return Err("private staging procfs mount failed");
            }

            let file = b"/abi-private-proc/sys/kernel/domainname\0";
            let open = a3((-100i64) as u64, file.as_ptr() as u64, 0, 0);
            let fd = match call(Syscall::Openat.raw(), open) {
                Some(fd) if (0..=u32::MAX as i64).contains(&fd) => fd as u32,
                _ => return Err("open must resolve files in the current mount namespace"),
            };
            let _ = call(Syscall::Close.raw(), a0(fd as u64));

            // ProtectHostname= takes this exact Linux path: first bind the
            // procfs control FILE onto itself, which must stack a distinct
            // mount in the private namespace; only then remount that top
            // layer read-only. A plain remount test is insufficient: it
            // misses the file-rooted stack that systemd observes through
            // mountinfo while constructing a service sandbox.
            let rooted_file = "/abi-private-root/abi-private-proc/sys/kernel/domainname";
            let before_bind = crate::handlers::current_mount_namespace()
                .and_then(|ns| ns.mount_id_at(rooted_file));
            let bind = SyscallArgs {
                arg0: file.as_ptr() as u64,
                arg1: file.as_ptr() as u64,
                arg2: 0,
                arg3: MS_BIND,
                ..Default::default()
            };
            if call(Syscall::Mount.raw(), bind) != Some(0) {
                return Err("self-bind of a procfs control file must succeed");
            }
            let after_bind = crate::handlers::current_mount_namespace()
                .and_then(|ns| ns.mount_id_at(rooted_file));
            if !matches!((before_bind, after_bind), (Some(before), Some(after)) if after != before)
            {
                return Err("self-bind must stack a distinct private file mount");
            }
            let mountinfo = crate::handlers::proc_ns_mountinfo(FAKE_TASK)
                .ok_or("private mount namespace must render mountinfo")?;
            if !mountinfo.lines().any(|line| {
                line.split('\t').nth(2) == Some("/abi-private-proc/sys/kernel/domainname")
            }) {
                return Err(
                    "mountinfo must expose the stacked file mount at its root-relative path",
                );
            }

            let remount = SyscallArgs {
                arg0: 0,
                arg1: file.as_ptr() as u64,
                arg2: 0,
                arg3: MS_BIND | MS_REMOUNT | MS_RDONLY,
                ..Default::default()
            };
            match call(Syscall::Mount.raw(), remount) {
                Some(0) => Ok(()),
                _ => Err("bind remount must validate files in the current mount namespace"),
            }
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        crate::handlers::__test_root_dir_reset();
        result
    })
}
kernel_test_in!(
    "syscall_abi/mount",
    smoke_abi_fsx2_mount_bind_remount_private_file_pos
);

fn smoke_abi_fsx2_mount_namespace_stack_pos() -> TestResult {
    with_setup(|| {
        let ns = narf_filesystem::MountNamespace::snapshot_global();
        let auth = narf_filesystem::bootstrap_mount_authority();
        let first: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
            narf_lib::tcb_arena::TcbArc::new(narf_filesystem::VirtiofsMount::new("stack-first"));
        let second: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
            narf_lib::tcb_arena::TcbArc::new(narf_filesystem::VirtiofsMount::new("stack-second"));
        if ns.mount_arc(&auth, "/abi-private-stack", first).is_err() {
            return Err("first private namespace mount failed");
        }
        let first_id = match ns.mount_id_at("/abi-private-stack") {
            Some(id) if id != 0 => id,
            _ => return Err("first private mount must expose a nonzero mount id"),
        };
        if ns.mount_arc(&auth, "/abi-private-stack", second).is_err() {
            return Err("private mount namespace must permit stacking at one target");
        }
        match ns.mount_id_at("/abi-private-stack") {
            Some(id) if id != first_id => {}
            _ => return Err("stacking a mount must change the visible mount id"),
        }
        match ns.list_mountinfo().last() {
            Some((_, parent, path, ..)) if *parent == first_id && path == "/abi-private-stack" => {}
            _ => return Err("a stacked mount must name the covered mount as its parent"),
        }
        match ns.resolve_absolute("/abi-private-stack", |fs, _| fs.name() == "stack-second") {
            Some(true) => Ok(()),
            _ => Err("private namespace path resolution must select the topmost mount"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_mount_namespace_stack_pos);

fn smoke_abi_fsx2_mount_namespace_move_pos() -> TestResult {
    with_setup(|| {
        let ns = narf_filesystem::MountNamespace::snapshot_global();
        let auth = narf_filesystem::bootstrap_mount_authority();
        let fs: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
            narf_lib::tcb_arena::TcbArc::new(narf_filesystem::VirtiofsMount::new("move-source"));
        if ns.mount_arc(&auth, "/abi-move-source", fs).is_err() {
            return Err("private namespace move setup failed");
        }
        if ns
            .move_mount("/abi-move-source", "/abi-move-target")
            .is_err()
        {
            return Err("moving a private namespace mount should succeed");
        }
        if ns.resolve_absolute("/abi-move-source", |fs, _| fs.name() == "move-source") == Some(true)
        {
            return Err("moved mount must no longer resolve at its source");
        }
        match ns.resolve_absolute("/abi-move-target", |fs, _| fs.name() == "move-source") {
            Some(true) => Ok(()),
            _ => Err("moved mount must resolve at its target"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_mount_namespace_move_pos);

fn smoke_abi_fsx2_mount_bind_remount_null_source_pos() -> TestResult {
    with_setup(|| {
        let source = b"none\0";
        let target = b"/abi-bind-remount\0";
        let tmpfs = b"tmpfs\0";
        let setup = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: tmpfs.as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), setup) != Some(0) {
            return Err("bind-remount target setup failed");
        }
        const MS_RDONLY: u64 = 1;
        const MS_REMOUNT: u64 = 1 << 5;
        const MS_BIND: u64 = 1 << 12;
        let remount = SyscallArgs {
            arg0: 0,
            arg1: target.as_ptr() as u64,
            arg2: 0,
            arg3: MS_BIND | MS_REMOUNT | MS_RDONLY,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), remount) {
            Some(0) => Ok(()),
            _ => Err("MS_BIND|MS_REMOUNT with NULL source must update the existing mount"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/mount",
    smoke_abi_fsx2_mount_bind_remount_null_source_pos
);

// ── mount: -EFAULT on an unreadable target pointer ────────────────────
//
// copy_user_cstr(arg1=bad, ...) fails → the handler's copy-failure branch,
// which returns -EFAULT. The first file's negative pins an unknown-fstype
// path (-ENODEV), a different failure branch.

fn smoke_abi_fsx2_mount_badtarget_neg() -> TestResult {
    with_setup(|| {
        let source = b"none\0";
        let fstype = b"tmpfs\0";
        let args = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: 0x0001_0000_0000_0000, // unreadable target (Linux ABI arg1)
            arg2: fstype.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        // A bad target pointer fails copy-in → -EFAULT (matching Linux).
        match call(Syscall::Mount.raw(), args) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("mount with an unreadable target must return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_mount_badtarget_neg);

// ── fsopen: ENODEV on an un-buildable fsname ──────────────────────────
//
// `fsopen` itself runs `get_fs_type` and refuses an unknown name with
// -ENODEV (Linux 6.18); it does not hand back a context that only fails at
// CMD_CREATE. The fsconfig checks that follow are the ones `fs/fsopen.c`
// makes before it even looks up the descriptor.

fn smoke_abi_fsx2_fsconfig_enodev_neg() -> TestResult {
    with_setup(|| {
        let fsname = b"nosuchfs\0";
        if call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) != Some(ENODEV) {
            return Err("fsopen of an unknown fsname must return -ENODEV");
        }
        // An unknown fsconfig command is -EOPNOTSUPP even on a closed fd.
        let unknown_cmd = SyscallArgs {
            arg0: 999,
            arg1: 99,
            ..Default::default()
        };
        if call(Syscall::Fsconfig.raw(), unknown_cmd) != Some(EOPNOTSUPP) {
            return Err("fsconfig with an unknown command must return -EOPNOTSUPP first");
        }
        // CMD_CREATE with a key is a shape error, also before the fd lookup.
        let key = b"size\0";
        let create_with_key = SyscallArgs {
            arg0: 999,
            arg1: FSCONFIG_CMD_CREATE,
            arg2: key.as_ptr() as u64,
            ..Default::default()
        };
        match call(Syscall::Fsconfig.raw(), create_with_key) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("fsconfig(CMD_CREATE, key) must return -EINVAL before -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi/mount_api", smoke_abi_fsx2_fsconfig_enodev_neg);

// ── fsconfig: FSCONFIG_SET_STRING reaches tmpfs creation ──────────────
//
// The SET_STRING arm retains the key/value for CMD_CREATE. A supported value
// builds successfully; an unsupported THP policy is rejected by TmpFs.

fn smoke_abi_fsx2_fsconfig_set_string_pos() -> TestResult {
    with_setup(|| {
        let fsname = b"tmpfs\0";
        let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen setup failed"),
        };
        let key = b"size\0";
        let val = b"64m\0";
        let args = SyscallArgs {
            arg0: fd,
            arg1: FSCONFIG_SET_STRING,
            arg2: key.as_ptr() as u64,
            arg3: val.as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Fsconfig.raw(), args) != Some(0) {
            return Err("fsconfig(SET_STRING) should retain a readable tmpfs option");
        }
        let create = SyscallArgs {
            arg0: fd,
            arg1: FSCONFIG_CMD_CREATE,
            ..Default::default()
        };
        match call(Syscall::Fsconfig.raw(), create) {
            Some(0) => Ok(()),
            _ => Err("fsconfig(CMD_CREATE) rejected a supported tmpfs size option"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/mount_api",
    smoke_abi_fsx2_fsconfig_set_string_pos
);

// mount(8)'s new-mount-API path supplies `source=tmpfs` as a generic VFS
// parameter before the filesystem-specific tmpfs options. Linux consumes
// `source` in vfs_parse_fs_param_source(); it must not reach the TmpFs option
// parser, where it would turn FSCONFIG_CMD_CREATE into EINVAL. These are the
// effective options from CachyOS's stock tmp.mount.
fn smoke_abi_fsx2_fsconfig_tmpfs_generic_source_pos() -> TestResult {
    with_setup(|| {
        let fsname = b"tmpfs\0";
        let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen setup failed"),
        };
        for (key, value) in [
            (b"source\0".as_slice(), b"tmpfs\0".as_slice()),
            (b"mode\0".as_slice(), b"1777\0".as_slice()),
            (b"size\0".as_slice(), b"50%\0".as_slice()),
            (b"nr_inodes\0".as_slice(), b"1m\0".as_slice()),
        ] {
            if call(
                Syscall::Fsconfig.raw(),
                SyscallArgs {
                    arg0: fd,
                    arg1: FSCONFIG_SET_STRING,
                    arg2: key.as_ptr() as u64,
                    arg3: value.as_ptr() as u64,
                    ..Default::default()
                },
            ) != Some(0)
            {
                return Err("fsconfig(SET_STRING) rejected a tmp.mount parameter");
            }
        }
        let create = SyscallArgs {
            arg0: fd,
            arg1: FSCONFIG_CMD_CREATE,
            ..Default::default()
        };
        match call(Syscall::Fsconfig.raw(), create) {
            Some(0) => Ok(()),
            _ => Err("generic source leaked into the tmpfs option parser"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/mount_api",
    smoke_abi_fsx2_fsconfig_tmpfs_generic_source_pos
);

fn smoke_abi_fsx2_fsconfig_tmpfs_option_rejected() -> TestResult {
    with_setup(|| {
        let fsname = b"tmpfs\0";
        let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen setup failed"),
        };
        // `shmem_parse_one` runs inside the SET call: the unsupported policy
        // is -EINVAL there, before any CMD_CREATE.
        let key = b"huge\0";
        let val = b"always\0";
        match call(
            Syscall::Fsconfig.raw(),
            SyscallArgs {
                arg0: fd,
                arg1: FSCONFIG_SET_STRING,
                arg2: key.as_ptr() as u64,
                arg3: val.as_ptr() as u64,
                ..Default::default()
            },
        ) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("tmpfs must reject an unsupported huge policy when it is set"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/mount_api",
    smoke_abi_fsx2_fsconfig_tmpfs_option_rejected
);

/// systemd's `mount_option_supported("tmpfs", "usrquota", NULL)`, call for
/// call (src/basic/mountpoint-util.c): a nonsense key must fail with
/// -EINVAL under both FSCONFIG_SET_FD and FSCONFIG_SET_FLAG — Linux parses
/// each parameter as it is set (`vfs_parse_fs_param` -> `shmem_parse_one`
/// -> -ENOPARAM -> "Unknown parameter") — and only then is the real key
/// tried, where 0 means "supported". NARF stored every key and returned 0,
/// so systemd logged "Unable to determine whether tmpfs supports 'usrquota'
/// mount option, assuming not: Resource temporarily unavailable".
fn smoke_abi_fsx2_fsconfig_tmpfs_unknown_param_einval() -> TestResult {
    with_setup(|| {
        const FSCONFIG_SET_FLAG: u64 = 0;
        const FSCONFIG_SET_FD: u64 = 5;
        let fsname = b"tmpfs\0";
        let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen setup failed"),
        };
        let bogus = b"adefinitelynotexistingmountoption\0";
        let set = |cmd: u64, key: &[u8], aux: u64| {
            call(
                Syscall::Fsconfig.raw(),
                SyscallArgs {
                    arg0: fd,
                    arg1: cmd,
                    arg2: key.as_ptr() as u64,
                    arg3: 0,
                    arg4: aux,
                    ..Default::default()
                },
            )
        };
        let result = (|| {
            if set(FSCONFIG_SET_FD, bogus, fd) != Some(EINVAL) {
                return Err("fsconfig(SET_FD) of an unknown tmpfs parameter must be EINVAL");
            }
            if set(FSCONFIG_SET_FLAG, bogus, 0) != Some(EINVAL) {
                return Err("fsconfig(SET_FLAG) of an unknown tmpfs parameter must be EINVAL");
            }
            if set(FSCONFIG_SET_FLAG, b"usrquota\0", 0) != Some(0) {
                return Err("fsconfig(SET_FLAG, \"usrquota\") on tmpfs must succeed");
            }
            // A known key with a missing value is a bad value, not a flag.
            if set(FSCONFIG_SET_FLAG, b"size\0", 0) != Some(EINVAL) {
                return Err("fsconfig(SET_FLAG, \"size\") without a value must be EINVAL");
            }
            Ok(())
        })();
        let _ = call(Syscall::Close.raw(), a0(fd));
        result
    })
}
kernel_test_in!(
    "syscall_abi/mount_api",
    smoke_abi_fsx2_fsconfig_tmpfs_unknown_param_einval
);

// ── move_mount: a relative target resolves against to_dfd ─────────────
//
// Build a real detached-mount fd, then pass a relative to_path with a
// to_dfd that is not open. Like any *at call, the relative name resolves
// against to_dfd, so the answer is -EBADF — not a blanket -EINVAL for "not
// absolute" (Linux 6.18 attaches `move_mount(mfd, "", dirfd, "t", ...)`).

fn smoke_abi_fsx2_move_mount_relpath_neg() -> TestResult {
    with_setup(|| {
        let fsname = b"tmpfs\0";
        let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen setup failed"),
        };
        let cargs = SyscallArgs {
            arg0: fd,
            arg1: FSCONFIG_CMD_CREATE,
            ..Default::default()
        };
        if call(Syscall::Fsconfig.raw(), cargs) != Some(0) {
            return Err("fsconfig setup failed");
        }
        let mfd = match call(Syscall::Fsmount.raw(), a2(fd, 0, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsmount setup failed"),
        };
        let to = b"relative-target\0"; // resolved against to_dfd 999 → EBADF
        let args = SyscallArgs {
            arg0: mfd,
            arg1: 0,
            arg2: 999,
            arg3: to.as_ptr() as u64,
            arg4: MOVE_MOUNT_F_EMPTY_PATH,
            ..Default::default()
        };
        match call(Syscall::MoveMount.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("move_mount with a relative to_path and a closed to_dfd must return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_move_mount_relpath_neg);

fn smoke_abi_fsx2_move_mount_private_namespace_pos() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        let result = (|| {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("private mount namespace setup failed");
            }
            let fsname = b"tmpfs\0";
            let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
                Some(v) if v >= 0 => v as u64,
                _ => return Err("fsopen setup failed"),
            };
            let create = SyscallArgs {
                arg0: fd,
                arg1: FSCONFIG_CMD_CREATE,
                ..Default::default()
            };
            if call(Syscall::Fsconfig.raw(), create) != Some(0) {
                return Err("fsconfig setup failed");
            }
            let mfd = match call(Syscall::Fsmount.raw(), a2(fd, 0, 0)) {
                Some(v) if v >= 0 => v as u64,
                _ => return Err("fsmount setup failed"),
            };
            let target = b"/proc\0";
            let attach = SyscallArgs {
                arg0: mfd,
                arg1: 0,
                arg2: (-100i64) as u64,
                arg3: target.as_ptr() as u64,
                arg4: MOVE_MOUNT_F_EMPTY_PATH,
                ..Default::default()
            };
            if call(Syscall::MoveMount.raw(), attach) != Some(0) {
                return Err("move_mount must attach into the private namespace");
            }
            let resolved_target = crate::handlers::apply_chroot_for_test("/proc");
            let attached = crate::handlers::current_mount_namespace()
                .and_then(|ns| {
                    ns.resolve_absolute(&resolved_target, |fs, rel| {
                        rel.is_empty() && fs.name() == "tmpfs"
                    })
                })
                .unwrap_or(false);
            if !attached {
                return Err("detached mount was not visible in the current namespace");
            }
            Ok(())
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_move_mount_private_namespace_pos
);

/// Directory-MUTATION syscalls must resolve through the caller's mount
/// namespace, exactly as `open` already does.
///
/// `open`/`read` go through `current_resolve_absolute()`, which consults the
/// task's `MountNamespace` and falls back to the global registry. Every
/// directory-mutation syscall — rename, renameat2, unlink, rmdir, symlink —
/// instead calls `registry().resolve_parent_absolute()` directly, because no
/// namespace-aware `current_resolve_parent_absolute` exists. A task in a
/// private mount namespace can therefore CREATE a file it cannot afterwards
/// rename or unlink: the parent resolves for one call and not the other.
///
/// This is what breaks udev. `systemd-udevd` runs with `PrivateMounts=yes`,
/// and `sd-device` publishes a database entry by writing
/// `/run/udev/data/.#<id><random>` and renaming it onto `/run/udev/data/<id>`.
/// The write succeeds, the rename returns ENOENT because the parent is
/// invisible to the global registry, and udevd reports "Failed to rename
/// temporary database file ... No such file or directory" for every device.
/// The same gap takes out its `/dev/char/<major>:<minor>` symlinks and
/// `/run/udev/watch/`.
fn smoke_abi_fsx2_rename_resolves_in_private_mount_namespace() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const O_CREAT_WRONLY: u64 = 0o100 | 0o1;
        const AT_FDCWD: u64 = (-100i64) as u64;
        let result = (|| {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("private mount namespace setup failed");
            }
            let ns = match crate::handlers::current_mount_namespace() {
                Some(ns) => ns,
                None => return Err("unshare did not install a mount namespace"),
            };
            // Mounted ONLY in this namespace — the global registry never
            // learns about it, which is the whole point.
            let auth = narf_filesystem::bootstrap_mount_authority();
            let fs: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
                narf_lib::tcb_arena::TcbArc::new(narf_filesystem::MemFs::with_seeds("nsdata", &[]));
            if ns.mount_arc(&auth, "/abi-nsdata", fs).is_err() {
                return Err("private-namespace mount setup failed");
            }

            // sd-device's publish shape: create the temporary, then rename.
            let tmp = b"/abi-nsdata/.#c226:0e270627d7a3faea1\0";
            let fin = b"/abi-nsdata/c226:0\0";
            let fd = call_open(tmp.as_ptr() as u64, O_CREAT_WRONLY).unwrap_or(-1);
            if fd < 0 {
                return Err("open(O_CREAT) could not create a file in the private namespace");
            }
            let _ = call(Syscall::Close.raw(), a0(fd as u64));

            let r = call(
                Syscall::Renameat.raw(),
                a3(AT_FDCWD, tmp.as_ptr() as u64, AT_FDCWD, fin.as_ptr() as u64),
            );
            match r {
                Some(0) => {}
                Some(-2) => {
                    return Err(
                        "rename reported ENOENT for a file open() had just created — directory-mutation syscalls bypass the task's mount namespace",
                    )
                }
                _ => return Err("rename in a private mount namespace did not succeed"),
            }
            // And the result must be visible under its new name.
            let check = call_open(fin.as_ptr() as u64, 0).unwrap_or(-1);
            if check < 0 {
                return Err("renamed file is not openable under its final name");
            }
            let _ = call(Syscall::Close.raw(), a0(check as u64));
            Ok(())
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_rename_resolves_in_private_mount_namespace
);

/// The rest of the directory-mutation family must resolve in the caller's
/// mount namespace too — `renameat2`, `unlink`, `rmdir` and `symlink` were
/// all routed through `current_resolve_parent_absolute()` alongside `rename`,
/// and a fix proven on one syscall proves nothing about the other four.
///
/// Each arm here would report ENOENT against the global registry, because
/// the mount exists only in this task's namespace.
fn smoke_abi_fsx2_mutations_resolve_in_private_mount_namespace() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const O_CREAT_WRONLY: u64 = 0o100 | 0o1;
        const RENAME_NOREPLACE: u64 = 1;
        const AT_FDCWD: u64 = (-100i64) as u64;
        const AT_REMOVEDIR: u64 = 0x200;
        let result = (|| {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("private mount namespace setup failed");
            }
            let ns = match crate::handlers::current_mount_namespace() {
                Some(ns) => ns,
                None => return Err("unshare did not install a mount namespace"),
            };
            let auth = narf_filesystem::bootstrap_mount_authority();
            let fs: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
                narf_lib::tcb_arena::TcbArc::new(narf_filesystem::MemFs::with_seeds("nsmut", &[]));
            if ns.mount_arc(&auth, "/abi-nsmut", fs).is_err() {
                return Err("private-namespace mount setup failed");
            }

            let make = |path: &[u8]| -> bool {
                let fd = call_open(path.as_ptr() as u64, O_CREAT_WRONLY).unwrap_or(-1);
                if fd < 0 {
                    return false;
                }
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                true
            };

            // renameat2(RENAME_NOREPLACE)
            let a = b"/abi-nsmut/r2-src\0";
            let b = b"/abi-nsmut/r2-dst\0";
            if !make(a) {
                return Err("could not create the renameat2 source");
            }
            let r = call_raw(
                Syscall::Renameat2.raw(),
                SyscallArgs {
                    arg0: AT_FDCWD,
                    arg1: a.as_ptr() as u64,
                    arg2: AT_FDCWD,
                    arg3: b.as_ptr() as u64,
                    arg4: RENAME_NOREPLACE,
                    arg5: 0,
                },
            );
            if r.value as i64 != 0 {
                return Err("renameat2 did not resolve in the private mount namespace");
            }

            // unlink
            let u = b"/abi-nsmut/to-unlink\0";
            if !make(u) {
                return Err("could not create the unlink target");
            }
            if call(Syscall::Unlinkat.raw(), a2(AT_FDCWD, u.as_ptr() as u64, 0)) != Some(0) {
                return Err("unlink did not resolve in the private mount namespace");
            }
            if call_open(u.as_ptr() as u64, 0).unwrap_or(-1) >= 0 {
                return Err("unlink reported success but the file is still there");
            }

            // symlink
            let link = b"/abi-nsmut/a-link\0";
            let target = b"r2-dst\0";
            if call(
                Syscall::Symlinkat.raw(),
                a2(target.as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
            ) != Some(0)
            {
                return Err("symlink did not resolve in the private mount namespace");
            }

            // rmdir
            let d = b"/abi-nsmut/a-dir\0";
            if call(
                Syscall::Mkdirat.raw(),
                a2(AT_FDCWD, d.as_ptr() as u64, 0o755),
            ) != Some(0)
            {
                return Err("mkdir did not resolve in the private mount namespace");
            }
            if call(
                Syscall::Unlinkat.raw(),
                a2(AT_FDCWD, d.as_ptr() as u64, AT_REMOVEDIR),
            ) != Some(0)
            {
                return Err("rmdir did not resolve in the private mount namespace");
            }
            Ok(())
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_mutations_resolve_in_private_mount_namespace
);

/// Cross-DIRECTORY rename must resolve in the caller's mount namespace too.
///
/// `cross_dir_rename` takes a different path from the same-directory case, so
/// it has its own test. Resolved in the global registry it would have kept
/// exactly the udev-class bug alive for any rename that moves a name between
/// two directories.
fn smoke_abi_fsx2_cross_dir_rename_in_private_mount_namespace() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const O_CREAT_WRONLY: u64 = 0o100 | 0o1;
        const AT_FDCWD: u64 = (-100i64) as u64;
        let result = (|| {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("private mount namespace setup failed");
            }
            let ns = match crate::handlers::current_mount_namespace() {
                Some(ns) => ns,
                None => return Err("unshare did not install a mount namespace"),
            };
            let auth = narf_filesystem::bootstrap_mount_authority();
            let fs: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
                narf_lib::tcb_arena::TcbArc::new(narf_filesystem::MemFs::with_seeds("nsxdir", &[]));
            if ns.mount_arc(&auth, "/abi-nsxdir", fs).is_err() {
                return Err("private-namespace mount setup failed");
            }
            for dir in [b"/abi-nsxdir/from\0".as_ref(), b"/abi-nsxdir/to\0".as_ref()] {
                if call(
                    Syscall::Mkdirat.raw(),
                    a2(AT_FDCWD, dir.as_ptr() as u64, 0o755),
                ) != Some(0)
                {
                    return Err("mkdir of a cross-directory rename endpoint failed");
                }
            }
            let src = b"/abi-nsxdir/from/entry\0";
            let dst = b"/abi-nsxdir/to/entry\0";
            let fd = call_open(src.as_ptr() as u64, O_CREAT_WRONLY).unwrap_or(-1);
            if fd < 0 {
                return Err("could not create the cross-directory rename source");
            }
            let _ = call(Syscall::Close.raw(), a0(fd as u64));

            match call(
                Syscall::Renameat.raw(),
                a3(
                    AT_FDCWD,
                    src.as_ptr() as u64,
                    AT_FDCWD,
                    dst.as_ptr() as u64,
                ),
            ) {
                Some(0) => {}
                Some(-2) => {
                    return Err(
                        "cross-directory rename reported ENOENT — cross_dir_rename bypasses the task's mount namespace",
                    )
                }
                _ => return Err("cross-directory rename in a private namespace did not succeed"),
            }
            if call_open(dst.as_ptr() as u64, 0).unwrap_or(-1) < 0 {
                return Err("cross-directory renamed file is not openable at its destination");
            }
            Ok(())
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_cross_dir_rename_in_private_mount_namespace
);

fn smoke_abi_fsx2_cross_dir_rename_errno() -> TestResult {
    with_memfs("/abi-xrn", "xrn", &[], || {
        const AT_FDCWD: u64 = (-100i64) as u64;
        const O_CREAT_WRONLY: u64 = 0o100 | 0o1;

        for dir in [
            c"/abi-xrn/d1",
            c"/abi-xrn/d2",
            c"/abi-xrn/d1/sub",
            c"/abi-xrn/d2/target_dir",
        ] {
            if call(
                Syscall::Mkdirat.raw(),
                a2(AT_FDCWD, dir.as_ptr() as u64, 0o755),
            ) != Some(0)
            {
                return Err("mkdir failed");
            }
        }
        let src_file = c"/abi-xrn/d1/f";
        let fd = call_open(src_file.as_ptr() as u64, O_CREAT_WRONLY).unwrap_or(-1);
        if fd < 0 {
            return Err("create file failed");
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));

        let target_file = c"/abi-xrn/d2/target_file";
        let fd = call_open(target_file.as_ptr() as u64, O_CREAT_WRONLY).unwrap_or(-1);
        if fd < 0 {
            return Err("create target file failed");
        }
        let _ = call(Syscall::Close.raw(), a0(fd as u64));

        // 1. Moving across different mounts returns -EXDEV (-18).
        let r = call(
            Syscall::Renameat.raw(),
            a3(
                AT_FDCWD,
                src_file.as_ptr() as u64,
                AT_FDCWD,
                c"/dev/xrn_foreign".as_ptr() as u64,
            ),
        );
        if r != Some(-18) {
            return Err("cross-mount rename must return -EXDEV (-18)");
        }

        // 2. Renaming a non-directory over an existing directory returns -EISDIR (-21).
        let r = call(
            Syscall::Renameat.raw(),
            a3(
                AT_FDCWD,
                src_file.as_ptr() as u64,
                AT_FDCWD,
                c"/abi-xrn/d2/target_dir".as_ptr() as u64,
            ),
        );
        if r != Some(-21) {
            return Err("renaming a file over a directory must return -EISDIR (-21)");
        }

        // 3. Renaming a directory over an existing non-directory returns -ENOTDIR (-20).
        let r = call(
            Syscall::Renameat.raw(),
            a3(
                AT_FDCWD,
                c"/abi-xrn/d1/sub".as_ptr() as u64,
                AT_FDCWD,
                target_file.as_ptr() as u64,
            ),
        );
        if r != Some(-20) {
            return Err("renaming a directory over a file must return -ENOTDIR (-20)");
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_cross_dir_rename_errno);

fn smoke_abi_fsx2_open_tree_clone_recursion() -> TestResult {
    with_setup(|| {
        const AT_FDCWD: u64 = (-100i64) as u64;
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const OPEN_TREE_CLONE: u64 = 1;
        const AT_RECURSIVE: u64 = 0x8000;
        const AT_EMPTY_PATH: u64 = 0x1000;
        let result = (|| {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("private mount namespace setup failed");
            }
            let ns = match crate::handlers::current_mount_namespace() {
                Some(ns) => ns,
                None => return Err("unshare did not install a mount namespace"),
            };
            let auth = narf_filesystem::bootstrap_mount_authority();
            let root: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
                narf_lib::tcb_arena::TcbArc::new(narf_filesystem::VirtiofsMount::new("tree-root"));
            let child: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
                narf_lib::tcb_arena::TcbArc::new(narf_filesystem::VirtiofsMount::new("tree-child"));
            if ns.mount_arc(&auth, "/abi-tree-source", root).is_err()
                || ns
                    .mount_arc(&auth, "/abi-tree-source/run/incoming", child)
                    .is_err()
            {
                return Err("detached-tree mount setup failed");
            }

            let clone = |dfd, path: &core::ffi::CStr, flags| {
                call(
                    Syscall::OpenTree.raw(),
                    a2(dfd, path.as_ptr() as u64, OPEN_TREE_CLONE | flags),
                )
                .filter(|fd| *fd >= 0)
                .map(|fd| fd as u64)
                .ok_or("open_tree(CLONE) failed")
            };
            let source = c"/abi-tree-source";
            let plain = clone(AT_FDCWD, source, 0)?;
            let recursive = clone(AT_FDCWD, source, AT_RECURSIVE)?;
            let plain_from_fd = clone(recursive, c"", AT_EMPTY_PATH)?;
            for (fd, target, expected_fs) in [
                (plain, c"/abi-plain", "tree-root"),
                (plain_from_fd, c"/abi-fd", "tree-root"),
                (recursive, c"/abi-rec", "tree-child"),
            ] {
                let attach = SyscallArgs {
                    arg0: fd,
                    arg1: c"".as_ptr() as u64,
                    arg2: AT_FDCWD,
                    arg3: target.as_ptr() as u64,
                    arg4: MOVE_MOUNT_F_EMPTY_PATH,
                    ..Default::default()
                };
                if call(Syscall::MoveMount.raw(), attach) != Some(0) {
                    return Err("move_mount of cloned tree failed");
                }
                let child_path = alloc::format!("{}/run/incoming", target.to_str().unwrap());
                if ns.resolve_absolute(&child_path, |fs, _| fs.name() == expected_fs) != Some(true)
                {
                    return Err("only a recursive clone should expose the child mount");
                }
            }
            Ok(())
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        result
    })
}
kernel_test_in!(
    "syscall_abi/mount",
    smoke_abi_fsx2_open_tree_clone_recursion
);

fn smoke_abi_fsx2_recursive_bind_preserves_descendant_mounts_pos() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MS_BIND: u64 = 1 << 12;
        const MS_REC: u64 = 1 << 14;
        let result = (|| {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("private mount namespace setup failed");
            }
            let ns = match crate::handlers::current_mount_namespace() {
                Some(ns) => ns,
                None => return Err("unshare did not install a mount namespace"),
            };
            let auth = narf_filesystem::bootstrap_mount_authority();
            let root: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
                narf_lib::tcb_arena::TcbArc::new(narf_filesystem::VirtiofsMount::new("rbind-root"));
            let child: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
                narf_lib::tcb_arena::TcbArc::new(narf_filesystem::VirtiofsMount::new(
                    "rbind-child",
                ));
            if ns.mount_arc(&auth, "/abi-rbind-source", root).is_err()
                || ns
                    .mount_arc(&auth, "/abi-rbind-source/sys/fs/cgroup", child)
                    .is_err()
            {
                return Err("recursive-bind mount setup failed");
            }
            // The mountpoint must exist (`do_mount`'s `user_path_at` is
            // -ENOENT otherwise) and `/` is read-only here, so create it in a
            // tmpfs. This test used to bind onto a path it never created and
            // passed only when an earlier test had left a filesystem stacked
            // on `/` that answered for any name — it failed or passed with the
            // link order of the test registry.
            let scratch: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
                match narf_filesystem::TmpFs::from_options("mode=0755", 0, 0) {
                    Ok(fs) => narf_lib::tcb_arena::TcbArc::new(fs),
                    Err(_) => return Err("tmpfs for the bind target failed"),
                };
            if ns.mount_arc(&auth, "/abi-rbind-dst", scratch).is_err() {
                return Err("tmpfs for the bind target did not mount");
            }
            let source = b"/abi-rbind-source\0";
            let target = b"/abi-rbind-dst/target\0";
            if call(Syscall::Mkdir.raw(), a2(target.as_ptr() as u64, 0o755, 0)) != Some(0) {
                return Err("recursive bind target mkdir failed");
            }
            let bind = SyscallArgs {
                arg0: source.as_ptr() as u64,
                arg1: target.as_ptr() as u64,
                arg2: 0,
                arg3: MS_BIND | MS_REC,
                ..Default::default()
            };
            if call(Syscall::Mount.raw(), bind) != Some(0) {
                return Err("recursive bind mount failed");
            }
            let child_visible = || {
                ns.resolve_absolute("/abi-rbind-dst/target/sys/fs/cgroup", |fs, rel| {
                    rel.is_empty() && fs.name() == "rbind-child"
                }) == Some(true)
            };
            if !child_visible() {
                return Err("recursive bind must rebase descendant mounts");
            }
            // A recursive self-bind is still `copy_tree` + `graft_tree`
            // (`__do_loopback`): it stacks a copy of the mount AND of each
            // mount below it — here the top and its one descendant.
            let before_self_bind = ns.list().len();
            let self_source = b"/abi-rbind-dst/target/\0";
            let self_bind = SyscallArgs {
                arg0: self_source.as_ptr() as u64,
                arg1: target.as_ptr() as u64,
                arg2: 0,
                arg3: MS_BIND | MS_REC,
                ..Default::default()
            };
            if call(Syscall::Mount.raw(), self_bind) != Some(0) {
                return Err("recursive self-bind failed");
            }
            if ns.list().len() != before_self_bind + 2 {
                return Err("recursive self-bind must copy the mount and its descendant");
            }
            if !child_visible() {
                return Err("recursive self-bind must keep the descendant visible");
            }
            Ok(())
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_recursive_bind_preserves_descendant_mounts_pos
);

// ── open_tree: ENOENT on an absolute path with no covering mount ──────
//
// path is absolute (passes the EINVAL guard). open_tree resolves it via
// `fs_arc_at`, which special-cases a "/" root mount as a fallback matching
// EVERY absolute path. Whether a root mount is present when this test runs
// depends on boot-initcall ordering (the initramfs / auto-root disk mount at
// "/" may or may not have landed yet) — the same flakiness documented on
// `smoke_filesystem_resolve_absolute`. So accept either outcome: ENOENT when
// nothing covers the path, or a valid fd when a root mount does cover it.

fn smoke_abi_fsx2_open_tree_enoent_neg() -> TestResult {
    with_setup(|| {
        let path = b"/abi-no-mount-here\0";
        match call(Syscall::OpenTree.raw(), a2(0, path.as_ptr() as u64, 0)) {
            Some(v) if v == ENOENT => Ok(()),
            _ => Err("open_tree: expected -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_open_tree_enoent_neg);

// ── fspick: EINVAL on a path that is not a mount root ─────────────────
//
// `fspick` requires `target.mnt->mnt_root == target.dentry`: a path that
// exists but is not the root of a mount is -EINVAL (Linux 6.18), where a
// relative path merely resolves against dfd like any *at call. Unknown flag
// bits are -EINVAL before the path is looked at.

fn smoke_abi_fsx2_fspick_relpath_neg() -> TestResult {
    with_memfs("/abi-fspick", "abi-fspick", &[("f", b"hi")], || {
        let below = b"/abi-fspick/f\0";
        if call(Syscall::Fspick.raw(), a2(0, below.as_ptr() as u64, 0)) != Some(EINVAL) {
            return Err("fspick of an existing non-mountpoint must return -EINVAL");
        }
        let root = b"/abi-fspick\0";
        match call(Syscall::Fspick.raw(), a2(0, root.as_ptr() as u64, 0x10)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("fspick with an unknown flag must return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_fspick_relpath_neg);

// ── mount_setattr: E2BIG above Linux's one-page struct bound ──────────
//
// The first file pins size==0 (lower bound) → EINVAL and size==32 success.
// Pin the size>PAGE_SIZE upper-bound E2BIG branch.

fn smoke_abi_fsx2_mount_setattr_oversize_neg() -> TestResult {
    with_setup(|| {
        let args = SyscallArgs {
            arg0: 0,
            arg4: 4097,
            ..Default::default()
        };
        match call(Syscall::MountSetattr.raw(), args) {
            Some(-7) => Ok(()),
            _ => Err("mount_setattr with size>PAGE_SIZE must return -E2BIG"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_mount_setattr_oversize_neg);

/// `mount_setattr(fd, "", AT_EMPTY_PATH | AT_RECURSIVE, attr)` changes the
/// mount the fd names AND every mount below it: `mount_setattr_prepare` and
/// `mount_setattr_commit` walk `for (m = mnt; m; m = next_mnt(m, mnt))`
/// when AT_RECURSIVE is set, and only the named mount without it.
///
/// bubblewrap 0.13 makes a whole `--bind` tree nosuid exactly this way; the
/// flag reached the top mount alone, so every submount of the sandbox root
/// still honoured set-user-ID binaries.
fn smoke_abi_fsx2_mount_setattr_recursive_reaches_submounts() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const O_PATH: u64 = 0o10000000;
        const AT_EMPTY_PATH: u64 = 0x1000;
        const AT_RECURSIVE: u64 = 0x8000;
        const MOUNT_ATTR_NOSUID: u64 = 0x2;
        const MOUNT_ATTR_NODEV: u64 = 0x4;
        let nosuid = narf_filesystem::mnt_flags::NOSUID;
        let nodev = narf_filesystem::mnt_flags::NODEV;
        // A private namespace, so nothing here outlives the case.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        if mount_fstype(b"/abi-msa-rec\0", b"tmpfs\0") != Some(0)
            || call_mkdir(c"/abi-msa-rec/sub".as_ptr() as u64, 0o755) != Some(0)
            || mount_fstype(b"/abi-msa-rec/sub\0", b"tmpfs\0") != Some(0)
            || call_mkdir(c"/abi-msa-rec/sub/deep".as_ptr() as u64, 0o755) != Some(0)
            || mount_fstype(b"/abi-msa-rec/sub/deep\0", b"tmpfs\0") != Some(0)
        {
            return Err("the tmpfs tree under /abi-msa-rec was not mounted");
        }
        let setattr = |path: &core::ffi::CStr, flags: u64, set: u64| -> Option<i64> {
            let fd = call_open(path.as_ptr() as u64, O_PATH).filter(|fd| *fd >= 0)? as u64;
            let attr = [set, 0u64, 0, 0];
            let r = call(
                Syscall::MountSetattr.raw(),
                SyscallArgs {
                    arg0: fd,
                    arg1: c"".as_ptr() as u64,
                    arg2: AT_EMPTY_PATH | flags,
                    arg3: attr.as_ptr() as u64,
                    arg4: 32,
                    arg5: 0,
                },
            );
            let _ = call(Syscall::Close.raw(), a0(fd));
            r
        };
        let flags = |path: &str| crate::handlers::current_mount_flags_exact(path).unwrap_or(0);
        if setattr(c"/abi-msa-rec", AT_RECURSIVE, MOUNT_ATTR_NOSUID) != Some(0) {
            return Err("mount_setattr(AT_EMPTY_PATH|AT_RECURSIVE) failed");
        }
        for path in ["/abi-msa-rec", "/abi-msa-rec/sub", "/abi-msa-rec/sub/deep"] {
            if flags(path) & nosuid == 0 {
                return Err("AT_RECURSIVE did not make every mount of the tree nosuid");
            }
        }
        // Without AT_RECURSIVE only the named mount changes.
        if setattr(c"/abi-msa-rec/sub", 0, MOUNT_ATTR_NODEV) != Some(0) {
            return Err("mount_setattr(AT_EMPTY_PATH) failed");
        }
        if flags("/abi-msa-rec/sub") & nodev == 0 {
            return Err("mount_setattr did not make the named mount nodev");
        }
        if flags("/abi-msa-rec/sub/deep") & nodev != 0 || flags("/abi-msa-rec") & nodev != 0 {
            return Err("mount_setattr without AT_RECURSIVE changed another mount");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/mount-setattr-rec",
    smoke_abi_fsx2_mount_setattr_recursive_reaches_submounts
);

// ── mount(MS_MOVE) carries the moved mount's subtree ──────────────────
//
// `do_move_mount` detaches the source mount together with every mount below
// it and attaches the whole tree at the target (`attach_recursive_mnt`), on
// top of whatever the target resolves to. systemd's PrivateDevices= relies
// on it: the private /dev tmpfs gets its pts/shm/mqueue binds in a
// temporary directory and is then MS_MOVEd into the service's root.

fn smoke_abi_fsx2_ms_move_carries_submounts() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MS_MOVE: u64 = 0x2000;
        const O_WRONLY: u64 = 0o1;
        const O_CREAT: u64 = 0o100;
        root_mount_points(&["/abi-mvt-src", "/abi-mvt-dst"]);
        // A private namespace, so nothing here outlives the case.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        if mount_fstype(b"/abi-mvt-src\0", b"tmpfs\0") != Some(0)
            || call_mkdir(c"/abi-mvt-src/sub".as_ptr() as u64, 0o755) != Some(0)
            || mount_fstype(b"/abi-mvt-src/sub\0", b"tmpfs\0") != Some(0)
        {
            return Err("the tmpfs tree under /abi-mvt-src was not mounted");
        }
        let marker = c"/abi-mvt-src/sub/marker";
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, marker.as_ptr() as u64, O_WRONLY | O_CREAT, 0o644),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("could not create a file in the submount"),
        }
        let moved = call(
            Syscall::Mount.raw(),
            SyscallArgs {
                arg0: c"/abi-mvt-src".as_ptr() as u64,
                arg1: c"/abi-mvt-dst".as_ptr() as u64,
                arg2: 0,
                arg3: MS_MOVE,
                arg4: 0,
                arg5: 0,
            },
        );
        if moved != Some(0) {
            return Err("mount(/abi-mvt-src, /abi-mvt-dst, MS_MOVE) failed");
        }
        let mut sb = [0u8; STAT_SIZE];
        let stat = |path: &core::ffi::CStr, sb: &mut [u8; STAT_SIZE]| {
            call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64)
        };
        if stat(c"/abi-mvt-dst/sub/marker", &mut sb) != Some(0) {
            return Err("the moved mount's submount did not move with it");
        }
        if stat(c"/abi-mvt-src/sub", &mut sb) != Some(ENOENT) {
            return Err("the submount stayed behind at the old path");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/mount-move-tree",
    smoke_abi_fsx2_ms_move_carries_submounts
);

// ── a new mount covers what was mounted below its mountpoint ──────────
//
// A path walk crosses into the topmost mount at every component
// (`__lookup_mnt` / `follow_mount`), so a filesystem mounted on a directory
// hides every mount made below that directory before it: those hang off the
// covered mount, which the walk no longer enters. bubblewrap's `--dev /dev`
// over `--ro-bind / /` is this shape: its fresh tmpfs on /newroot/dev covers
// the bound copies of /dev/shm and /dev/pts, and it then creates its own
// `shm` and `pts` in the tmpfs. Unmounting the cover reveals the tree again.

fn smoke_abi_fsx2_new_mount_covers_earlier_submounts() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const O_WRONLY: u64 = 0o1;
        const O_CREAT: u64 = 0o100;
        root_mount_points(&["/abi-cover"]);
        // A private namespace, so nothing here outlives the case.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        if mount_fstype(b"/abi-cover\0", b"tmpfs\0") != Some(0)
            || call_mkdir(c"/abi-cover/dev".as_ptr() as u64, 0o755) != Some(0)
            || mount_fstype(b"/abi-cover/dev\0", b"tmpfs\0") != Some(0)
            || call_mkdir(c"/abi-cover/dev/shm".as_ptr() as u64, 0o755) != Some(0)
            || mount_fstype(b"/abi-cover/dev/shm\0", b"tmpfs\0") != Some(0)
        {
            return Err("the tmpfs tree under /abi-cover/dev was not mounted");
        }
        let marker = c"/abi-cover/dev/shm/marker";
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, marker.as_ptr() as u64, O_WRONLY | O_CREAT, 0o644),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("could not create a file in /abi-cover/dev/shm"),
        }
        // The cover: a fresh tmpfs on /abi-cover/dev.
        if mount_fstype(b"/abi-cover/dev\0", b"tmpfs\0") != Some(0) {
            return Err("mounting a tmpfs over /abi-cover/dev failed");
        }
        let mut sb = [0u8; STAT_SIZE];
        let stat = |path: &core::ffi::CStr, sb: &mut [u8; STAT_SIZE]| {
            call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64)
        };
        if stat(c"/abi-cover/dev/shm", &mut sb) != Some(ENOENT) {
            return Err("a mount made below the mountpoint earlier shows through the new mount");
        }
        if call_mkdir(c"/abi-cover/dev/shm".as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir in the new mount found the covered mount (EEXIST)");
        }
        if stat(marker, &mut sb) != Some(ENOENT) {
            return Err("the covered mount's files show through the new directory");
        }
        // A plain umount of the cover: its own `shm` is a directory, not a
        // mount, so nothing pins it.
        if call(
            Syscall::Umount2.raw(),
            a1(c"/abi-cover/dev".as_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("umount2 of the covering tmpfs failed");
        }
        if stat(marker, &mut sb) != Some(0) {
            return Err("unmounting the cover did not reveal the mounts below it");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/mount-cover",
    smoke_abi_fsx2_new_mount_covers_earlier_submounts
);

// ── umount2 of a covered mount's path ─────────────────────────────────
//
// `path_umount` resolves the target like any path, into the topmost mount
// at each component, and `path_mounted` then requires the result to be the
// root of the mount it reached. A mount covered by a later one over a
// directory above it is not reachable that way: its path names whatever the
// cover holds there — nothing (-ENOENT) or a plain directory (-EINVAL).

fn smoke_abi_fsx2_umount2_of_a_covered_mount_misses_it() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        root_mount_points(&["/abi-ucov"]);
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        if mount_fstype(b"/abi-ucov\0", b"tmpfs\0") != Some(0)
            || call_mkdir(c"/abi-ucov/dev".as_ptr() as u64, 0o755) != Some(0)
            || mount_fstype(b"/abi-ucov/dev\0", b"tmpfs\0") != Some(0)
            || call_mkdir(c"/abi-ucov/dev/shm".as_ptr() as u64, 0o755) != Some(0)
            || mount_fstype(b"/abi-ucov/dev/shm\0", b"tmpfs\0") != Some(0)
            || mount_fstype(b"/abi-ucov/dev\0", b"tmpfs\0") != Some(0)
        {
            return Err("the covered tree under /abi-ucov/dev was not mounted");
        }
        let umount =
            |path: &core::ffi::CStr| call(Syscall::Umount2.raw(), a1(path.as_ptr() as u64, 0));
        if umount(c"/abi-ucov/dev/shm") != Some(ENOENT) {
            return Err("umount2 reached a covered mount through a path the cover lacks");
        }
        if call_mkdir(c"/abi-ucov/dev/shm".as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir of shm in the cover failed");
        }
        if umount(c"/abi-ucov/dev/shm") != Some(EINVAL) {
            return Err("umount2 of the cover's own directory is not EINVAL");
        }
        // With the cover gone the old mount is reachable, and unmountable.
        if umount(c"/abi-ucov/dev") != Some(0) || umount(c"/abi-ucov/dev/shm") != Some(0) {
            return Err("the uncovered mount could not be unmounted");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/umount-covered",
    smoke_abi_fsx2_umount2_of_a_covered_mount_misses_it
);

// ── MS_MOVE into the moved mount's own subtree ────────────────────────
//
// `do_move_mount` walks up from the target's mount and refuses with -ELOOP
// when it meets the mount being moved: a tree cannot be attached inside
// itself, and that includes onto itself.

fn smoke_abi_fsx2_ms_move_into_its_own_tree_is_eloop() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MS_MOVE: u64 = 0x2000;
        root_mount_points(&["/abi-mvl"]);
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        if mount_fstype(b"/abi-mvl\0", b"tmpfs\0") != Some(0)
            || call_mkdir(c"/abi-mvl/sub".as_ptr() as u64, 0o755) != Some(0)
        {
            return Err("the tmpfs at /abi-mvl was not mounted");
        }
        let mv = |target: &core::ffi::CStr| {
            call(
                Syscall::Mount.raw(),
                a4(
                    c"/abi-mvl".as_ptr() as u64,
                    target.as_ptr() as u64,
                    0,
                    MS_MOVE,
                    0,
                ),
            )
        };
        if mv(c"/abi-mvl/sub") != Some(ELOOP) {
            return Err("MS_MOVE into the moved mount's own tree is not ELOOP");
        }
        if mv(c"/abi-mvl") != Some(ELOOP) {
            return Err("MS_MOVE of a mount onto itself is not ELOOP");
        }
        // The refused moves left the mount where it was.
        let mut sb = [0u8; STAT_SIZE];
        if call_stat(c"/abi-mvl/sub".as_ptr() as u64, sb.as_mut_ptr() as u64) != Some(0) {
            return Err("a refused MS_MOVE changed the mount table");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/mount-move-loop",
    smoke_abi_fsx2_ms_move_into_its_own_tree_is_eloop
);

// ── filesystem type names in the mount listings ───────────────────────
//
// `show_mountinfo` and `show_vfsmnt` print the superblock's type with
// `show_type`: `sb->s_type->name`, followed by `.<subtype>` when the
// superblock has one (FUSE: `fuse.portal`, `fuse.sshfs`). The type is the
// registered filesystem type — `vfat`, `tmpfs`, `overlay` — never a label of
// the instance. A bind mount is its source's superblock and prints its type.
// `/proc/filesystems` lists each registered type once, under its Linux name.

/// The type field (after `-`) of the `/proc/self/mountinfo` row whose mount
/// point is `path`, and the third field of its `/proc/self/mounts` row.
fn listed_fs_types(
    path: &str,
) -> Result<(alloc::string::String, alloc::string::String), &'static str> {
    let info = read_mount_listing(c"/proc/self/mountinfo")?;
    let mounts = read_mount_listing(c"/proc/self/mounts")?;
    let from_info = info
        .lines()
        .rfind(|line| line.split(' ').nth(4) == Some(path))
        .and_then(|line| line.split(" - ").nth(1))
        .and_then(|tail| tail.split(' ').next())
        .ok_or("the mount is not in /proc/self/mountinfo")?;
    let from_mounts = mounts
        .lines()
        .rfind(|line| line.split(' ').nth(1) == Some(path))
        .and_then(|line| line.split(' ').nth(2))
        .ok_or("the mount is not in /proc/self/mounts")?;
    Ok((from_info.into(), from_mounts.into()))
}

fn smoke_abi_fsx2_mount_listings_print_linux_fs_types() -> TestResult {
    with_setup(|| {
        use core::fmt::Write as _;
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const MS_BIND: u64 = 0x1000;
        let _mountinfo = narf_filesystem::procfs::MountinfoHookGuard::install(
            crate::handlers::proc_ns_mountinfo,
        );
        root_mount_points(&["/abi-fstn-bind"]);
        // A private namespace, so nothing here outlives the case.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        let auth = bootstrap_mount_authority();
        let fuse = |subtype: &'static str| {
            let conn =
                narf_lib::tcb_arena::TcbArc::new(narf_filesystem::fuse_conn::FuseConnection::new());
            narf_lib::tcb_arena::TcbArc::new(narf_filesystem::fuse_conn::FuseFs::new(subtype, conn))
                as narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>
        };
        let upper = narf_filesystem::FsInstance::root(&MemFs::new("abi-fstn-upper"));
        let lower = narf_filesystem::FsInstance::root(&MemFs::new("abi-fstn-lower"));
        let overlay =
            narf_filesystem::OverlayFs::new("abi-fstn-overlay", upper, alloc::vec![lower]);
        let installed = narf_lib::tcb_arena::TcbArc::new(MemFs::new("btrfs"));
        let root_overlay = narf_filesystem::root_mount::tmpfs_overlay_root(installed)
            .map_err(|_| "could not build the root overlay")?;
        let fixtures: [(
            &str,
            narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>,
            &str,
        ); 6] = [
            // An in-memory tree under a label is tmpfs to Linux.
            (
                "/abi-fstn-mem",
                narf_lib::tcb_arena::TcbArc::new(MemFs::new("abi-fstn-label")),
                "tmpfs",
            ),
            // One standing in for a Linux pseudo-filesystem keeps its type.
            (
                "/abi-fstn-sec",
                narf_lib::tcb_arena::TcbArc::new(MemFs::new("securityfs")),
                "securityfs",
            ),
            ("/abi-fstn-fuse", fuse("portal"), "fuse.portal"),
            ("/abi-fstn-fuse-plain", fuse("fuse"), "fuse"),
            (
                "/abi-fstn-ovl",
                narf_lib::tcb_arena::TcbArc::new(overlay),
                "overlay",
            ),
            // The session overlay over an installed root stands in for it.
            ("/abi-fstn-rootov", root_overlay, "btrfs"),
        ];
        for (path, fs, want) in fixtures {
            if crate::handlers::current_mount_arc(&auth, path, fs).is_err() {
                return Err("could not mount a type-name fixture");
            }
            let (info, mounts) = listed_fs_types(path)?;
            if info != want || mounts != want {
                let _ = writeln!(
                    narf_console::Writer,
                    "{path}: {info} / {mounts}, want {want}"
                );
                return Err("a mount listing printed a type Linux does not have");
            }
        }
        // A bind prints its source's type.
        let bound = call(
            Syscall::Mount.raw(),
            a4(
                c"/abi-fstn-mem".as_ptr() as u64,
                c"/abi-fstn-bind".as_ptr() as u64,
                0,
                MS_BIND,
                0,
            ),
        );
        if bound != Some(0) {
            return Err("mount(MS_BIND) of the labelled tree failed");
        }
        let (info, mounts) = listed_fs_types("/abi-fstn-bind")?;
        if info != "tmpfs" || mounts != "tmpfs" {
            return Err("a bind mount did not print its source's type");
        }
        // /proc/filesystems: Linux names only, NARF's aliases left out.
        let filesystems = read_mount_listing(c"/proc/filesystems")?;
        let listed = |ty: &str| {
            filesystems
                .lines()
                .any(|line| line.split_whitespace().last() == Some(ty))
        };
        for alias in [
            "shmfs",
            "shm",
            "procfs",
            "devfs",
            "bpffs",
            "memfs",
            "overlayfs",
            "fat",
            "fat16",
            "fat32",
        ] {
            if listed(alias) {
                let _ = writeln!(narf_console::Writer, "/proc/filesystems lists {alias}");
                return Err("/proc/filesystems lists a type name Linux does not register");
            }
        }
        for linux in ["tmpfs", "proc", "sysfs", "devtmpfs", "bpf"] {
            if !listed(linux) {
                return Err("/proc/filesystems lost a Linux type");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/fstype-names",
    smoke_abi_fsx2_mount_listings_print_linux_fs_types
);

// ── mount: fstype breadth for systemd's early-boot pseudo-filesystems ──
//
// systemd mounts many pseudo-filesystems (proc, sysfs, tmpfs, securityfs,
// debugfs, cgroup2, mqueue, …). The shared dispatch (mount_api::build_fs)
// backs the ones NARF can with a real FsInstance and the rest with an empty
// in-memory directory; either way the mount succeeds and the mountpoint is
// statable as a directory. Linux mount(2) ABI: (source, target, fstype,
// flags, data), all NUL-terminated.

fn mount_fstype(target: &[u8], fstype: &[u8]) -> Option<i64> {
    let source = b"none\0";
    let args = SyscallArgs {
        arg0: source.as_ptr() as u64,
        arg1: target.as_ptr() as u64,
        arg2: fstype.as_ptr() as u64,
        arg3: 0, // flags
        arg4: 0, // data
        ..Default::default()
    };
    call(Syscall::Mount.raw(), args)
}

fn smoke_abi_fsx2_mount_tmpfs_statable_pos() -> TestResult {
    with_setup(|| {
        let target = b"/abi-tmpfs-stat\0";
        let fstype = b"tmpfs\0";
        if mount_fstype(target, fstype) != Some(0) {
            return Err("mount of tmpfs at a fresh target should return 0");
        }
        // The mountpoint must now be statable as a directory.
        let mut sb = [0u8; 256];
        match call_stat(target.as_ptr() as u64, sb.as_mut_ptr() as u64) {
            Some(0) => Ok(()),
            _ => Err("a mounted tmpfs root must be statable"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_mount_tmpfs_statable_pos);

fn smoke_abi_fsx2_mount_securityfs_pseudo_pos() -> TestResult {
    with_setup(|| {
        // systemd's sys-kernel-security.mount unit mounts securityfs; the
        // mount must succeed and its root be a statable directory.
        let target = b"/abi-securityfs\0";
        let fstype = b"securityfs\0";
        if mount_fstype(target, fstype) != Some(0) {
            return Err("mount of securityfs (empty-dir pseudo) should return 0");
        }
        let mut sb = [0u8; 256];
        match call_stat(target.as_ptr() as u64, sb.as_mut_ptr() as u64) {
            Some(0) => Ok(()),
            _ => Err("a mounted securityfs root must be statable"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_mount_securityfs_pseudo_pos);

/// securityfs `lsm` through `mount(2)` + `openat` + `read`: the active LSM
/// names, comma-separated with no trailing newline
/// (`security/inode.c::lsm_read`), in the order `lsm_list_modules(2)`
/// reports their ids. systemd reads this file to decide whether an LSM
/// (the BPF LSM, say) is active, so it must list only what NARF enforces.
fn smoke_abi_fsx2_securityfs_lsm_lists_active_modules() -> TestResult {
    with_setup(|| {
        let target = b"/abi-securityfs-lsm\0";
        let path = b"/abi-securityfs-lsm/lsm\0";
        if mount_fstype(target, b"securityfs\0") != Some(0) {
            return Err("mount of securityfs should return 0");
        }
        let fd = match call(
            Syscall::Openat.raw(),
            a3((-100i64) as u64, path.as_ptr() as u64, 0, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open of securityfs lsm failed"),
        };
        let mut buf = [0u8; 128];
        let read = call(
            Syscall::Read.raw(),
            a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd));
        let n = match read {
            Some(n) if n >= 0 => n as usize,
            _ => return Err("read of securityfs lsm failed"),
        };
        if &buf[..n] != b"capability,landlock" {
            return Err("securityfs lsm != \"capability,landlock\" (no newline)");
        }
        // The same modules, in the same order, as lsm_list_modules(2):
        // LSM_ID_CAPABILITY (100), LSM_ID_LANDLOCK (110).
        let mut ids = [0u8; 16];
        let mut size = 16u64.to_ne_bytes();
        let args = a3(ids.as_mut_ptr() as u64, size.as_mut_ptr() as u64, 0, 0);
        if call(Syscall::LsmListModules.raw(), args) != Some(2) {
            return Err("lsm_list_modules did not report two modules");
        }
        let first = u64::from_ne_bytes(ids[..8].try_into().unwrap_or([0; 8]));
        let second = u64::from_ne_bytes(ids[8..].try_into().unwrap_or([0; 8]));
        if (first, second) != (100, 110) {
            return Err("lsm_list_modules order differs from securityfs lsm");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/securityfs",
    smoke_abi_fsx2_securityfs_lsm_lists_active_modules
);

// ── mount: a propagation-only change mounts nothing ────────────────────
//
// systemd marks the mount tree private/slave with
// mount(NULL, "/", NULL, MS_REC|MS_PRIVATE, NULL), which changes the mounts
// that are there. What the types do is in `abi_propagation_tests`.

fn smoke_abi_fsx2_mount_propagation_noop_pos() -> TestResult {
    with_setup(|| {
        const MS_PRIVATE: u64 = 1 << 18;
        const MS_REC: u64 = 1 << 14;
        let source = b"none\0";
        let target = b"/\0";
        // NULL fstype (arg2=0) + propagation flags only.
        let args = SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: 0, // NULL fstype
            arg3: MS_PRIVATE | MS_REC,
            arg4: 0,
            ..Default::default()
        };
        match call(Syscall::Mount.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("a propagation-only mount (MS_PRIVATE|MS_REC) must be a no-op success"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_mount_propagation_noop_pos);

// ── mount: a genuinely-unknown fstype is -ENODEV, never the -1 sentinel ─

fn smoke_abi_fsx2_mount_garbage_fstype_neg() -> TestResult {
    with_setup(|| {
        let target = b"/abi-garbage\0";
        let fstype = b"notarealfs\0";
        match mount_fstype(target, fstype) {
            Some(v) if v == ENODEV => Ok(()),
            _ => Err("mount of a garbage fstype must return -ENODEV"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_mount_garbage_fstype_neg);

// ── new-mount-API: full fsopen→fsconfig(CREATE)→fsmount→move_mount chain ─
//
// The decomposed mount path must register a mount equivalent to the classic
// path. Drive the whole chain and assert the destination appears in
// registry().list().

fn smoke_abi_fsx2_new_mount_api_chain_registers_pos() -> TestResult {
    with_setup(|| {
        let dest = "/abi-newapi-chain";
        // fsopen("tmpfs").
        let fsname = b"tmpfs\0";
        let fd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsopen(tmpfs) should return a context fd"),
        };
        // fsconfig(fd, CMD_CREATE) — materialize the backend.
        let cargs = SyscallArgs {
            arg0: fd,
            arg1: FSCONFIG_CMD_CREATE,
            ..Default::default()
        };
        if call(Syscall::Fsconfig.raw(), cargs) != Some(0) {
            return Err("fsconfig(CMD_CREATE) should return 0");
        }
        // fsmount(fd, 0, 0) — detached mount fd.
        let mfd = match call(Syscall::Fsmount.raw(), a2(fd, 0, 0)) {
            Some(v) if v >= 0 => v as u64,
            _ => return Err("fsmount on a created context should return a mount fd"),
        };
        // move_mount(mfd, "", AT_FDCWD, dest, MOVE_MOUNT_F_EMPTY_PATH).
        let empty = b"\0";
        let mut dest_c = [0u8; 32];
        dest_c[..dest.len()].copy_from_slice(dest.as_bytes());
        let mvargs = SyscallArgs {
            arg0: mfd,
            arg1: empty.as_ptr() as u64,
            arg2: 0xffffffffffffff9c, // AT_FDCWD
            arg3: dest_c.as_ptr() as u64,
            arg4: MOVE_MOUNT_F_EMPTY_PATH,
            ..Default::default()
        };
        if call(Syscall::MoveMount.raw(), mvargs) != Some(0) {
            return Err("move_mount of the detached mount should return 0");
        }
        // The destination must now appear in the mount registry.
        let mounted = narf_filesystem::registry()
            .list()
            .iter()
            .any(|p| p.as_str() == dest);
        if mounted {
            Ok(())
        } else {
            Err("the new-mount-API chain must register the mount in registry().list()")
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_new_mount_api_chain_registers_pos
);

// `mount(8)` may address its destination through an O_PATH handle, using
// `/proc/self/fd/N` as move_mount(2)'s `to_path`.  This must name the opened
// directory, not a literal procfs path: systemd verifies the resulting mount
// in its own `/proc/self/mountinfo` immediately after the helper exits.
fn smoke_abi_fsx2_new_mount_api_procfd_target_pos() -> TestResult {
    with_setup(|| {
        let destination = b"/abi-newapi-procfd-target\0";
        if mount_fstype(destination, b"tmpfs\0") != Some(0) {
            return Err("could not create a directory to address through an fd");
        }
        let dirfd = match call_open(destination.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open of new-mount destination should return a directory fd"),
        };

        let fsname = b"debugfs\0";
        let fsfd = match call(Syscall::Fsopen.raw(), a1(fsname.as_ptr() as u64, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("fsopen(debugfs) should return a context fd"),
        };
        let create = SyscallArgs {
            arg0: fsfd,
            arg1: FSCONFIG_CMD_CREATE,
            ..Default::default()
        };
        if call(Syscall::Fsconfig.raw(), create) != Some(0) {
            return Err("fsconfig(CMD_CREATE) for debugfs should succeed");
        }
        let mountfd = match call(Syscall::Fsmount.raw(), a2(fsfd, 0, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("fsmount(debugfs) should return a detached mount fd"),
        };

        let procfd_target = alloc::format!("/proc/self/fd/{dirfd}");
        let mut procfd_target_c = procfd_target.into_bytes();
        procfd_target_c.push(0);
        let empty = b"\0";
        let move_args = SyscallArgs {
            arg0: mountfd,
            arg1: empty.as_ptr() as u64,
            arg2: (-100i64) as u64, // AT_FDCWD
            arg3: procfd_target_c.as_ptr() as u64,
            arg4: MOVE_MOUNT_F_EMPTY_PATH,
            ..Default::default()
        };
        let moved = call(Syscall::MoveMount.raw(), move_args) == Some(0);
        let _ = call(Syscall::Close.raw(), a0(dirfd));
        let visible_type = narf_filesystem::registry()
            .resolve_absolute("/abi-newapi-procfd-target", |fs, _| {
                alloc::string::String::from(fs.name())
            })
            .as_deref()
            == Some("debugfs");
        if moved && visible_type {
            Ok(())
        } else {
            Err("move_mount(/proc/self/fd/N) must attach at the opened directory")
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_new_mount_api_procfd_target_pos
);

// ─────────────────────────────────────────────────────────────────────
// Bind-mount failures used to report success — fs/namespace.c::do_loopback
//
// A swallowed failure is the worst shape in the whole errno audit. A wrong
// errno at least tells the caller something went wrong; "success" for a
// mount that was never attached sends it on to remount, or exec into, a
// directory it believes it isolated.
// ─────────────────────────────────────────────────────────────────────

fn bind_call(source: &[u8], target: &[u8]) -> Option<i64> {
    const MS_BIND: u64 = 0x1000;
    call(
        Syscall::Mount.raw(),
        SyscallArgs {
            arg0: source.as_ptr() as u64,
            arg1: target.as_ptr() as u64,
            arg2: 0,
            arg3: MS_BIND,
            arg4: 0,
            ..Default::default()
        },
    )
}

fn smoke_abi_fsx2_bind_missing_source_is_enoent() -> TestResult {
    with_setup(|| {
        // `err = kern_path(old_name, ...); if (err) return err;` — an
        // unresolvable source is -ENOENT. This reported 0.
        let src = b"/abi-bind-nothing-here/deeper\0";
        let dst = b"/abi-bind-missing-dst\0";
        match bind_call(src, dst) {
            Some(-2) => Ok(()),
            Some(0) => Err("bind of a non-existent source reported SUCCESS"),
            _ => Err("bind of a missing source should be -ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_bind_missing_source_is_enoent);

fn smoke_abi_fsx2_bind_empty_source_is_einval() -> TestResult {
    with_setup(|| {
        // `if (!old_name || !*old_name) return -EINVAL;` — a bind has
        // nothing to bind FROM without a source, and an empty string would
        // otherwise resolve against the cwd and bind something arbitrary.
        let src = b"\0";
        let dst = b"/abi-bind-empty-dst\0";
        match bind_call(src, dst) {
            Some(-22) => Ok(()),
            Some(0) => Err("bind with an empty source reported SUCCESS"),
            _ => Err("bind with an empty source should be -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_bind_empty_source_is_einval);

fn smoke_abi_fsx2_bind_still_succeeds_for_a_real_source() -> TestResult {
    with_setup(|| {
        // The other half: reporting failures must not start refusing the
        // binds that work. A real tmpfs source still binds, and — the case
        // the previous "leave it alone" note was written about — a FILE
        // bound over ITSELF still succeeds, because build_bind_fs registers
        // a FileMount and overmounting is supported. systemd does exactly
        // this to protect procfs control files.
        let src_source = b"none\0";
        let src_target = b"/abi-bind-ok-src\0";
        let tmpfs = b"tmpfs\0";
        let margs = SyscallArgs {
            arg0: src_source.as_ptr() as u64,
            arg1: src_target.as_ptr() as u64,
            arg2: tmpfs.as_ptr() as u64,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), margs) != Some(0) {
            return Err("source tmpfs setup mount failed");
        }
        let dst = b"/abi-bind-ok-dst\0";
        match bind_call(src_target, dst) {
            Some(0) => {}
            _ => return Err("bind of a real source no longer succeeds"),
        }
        // Self-bind of the same mount root.
        match bind_call(src_target, src_target) {
            Some(0) => Ok(()),
            Some(v) if v < 0 => Err("a self-bind now fails; systemd's ProtectKernelTunables path"),
            _ => Err("self-bind returned an unexpected value"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_bind_still_succeeds_for_a_real_source
);

// ── the xattr `*at` family (Linux 6.13) ───────────────────────────────
//
// `fs/xattr.c` has four bodies — `path_setxattrat`, `path_getxattrat`,
// `path_listxattrat`, `path_removexattrat` — and all sixteen entry points
// are presets over them: plain (`AT_FDCWD, path, 0`), `l` (`AT_FDCWD, path,
// AT_SYMLINK_NOFOLLOW`), `f` (`fd, NULL, AT_EMPTY_PATH`) and the `*at`
// forms, which pass the caller's own three.

/// A round trip through `setxattrat` and `getxattrat`.
///
/// The value and flags travel inside `struct xattr_args { __aligned_u64
/// value; __u32 size; __u32 flags; }` rather than in registers, so this
/// also pins the struct's layout: a get that read the fields at the wrong
/// offsets would still "work" for a zero-length value.
fn smoke_abi_fsx2_setxattrat_getxattrat_round_trip() -> TestResult {
    const AT_FDCWD: u64 = (-100i64) as u64;
    with_memfs("/xat", "xat", &[("f", b"hi")], || {
        let path = b"/xat/f\0";
        let name = b"user.at\0";
        let val = b"round-trip";
        let mut args = [0u8; 16];
        args[0..8].copy_from_slice(&(val.as_ptr() as u64).to_ne_bytes());
        args[8..12].copy_from_slice(&(val.len() as u32).to_ne_bytes());
        // args.flags = 0 (neither XATTR_CREATE nor XATTR_REPLACE).
        let set = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: 0, // at_flags
            arg3: name.as_ptr() as u64,
            arg4: args.as_ptr() as u64,
            arg5: 16,
        };
        if call(Syscall::Setxattrat.raw(), set) != Some(0) {
            return Err("setxattrat should store the attribute");
        }
        let mut out = [0u8; 32];
        let mut gargs = [0u8; 16];
        gargs[0..8].copy_from_slice(&(out.as_mut_ptr() as u64).to_ne_bytes());
        gargs[8..12].copy_from_slice(&(out.len() as u32).to_ne_bytes());
        let get = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: 0,
            arg3: name.as_ptr() as u64,
            arg4: gargs.as_ptr() as u64,
            arg5: 16,
        };
        match call(Syscall::Getxattrat.raw(), get) {
            Some(n) if n == val.len() as i64 => {}
            _ => return Err("getxattrat should report the stored value's length"),
        }
        if &out[..val.len()] != val {
            return Err("getxattrat returned a different value than setxattrat stored");
        }
        // The plain form is the same body with (AT_FDCWD, path, 0), so it
        // must see the very same attribute.
        let mut out2 = [0u8; 32];
        let legacy = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: name.as_ptr() as u64,
            arg2: out2.as_mut_ptr() as u64,
            arg3: out2.len() as u64,
            ..Default::default()
        };
        match call(Syscall::Getxattr.raw(), legacy) {
            Some(n) if n == val.len() as i64 && &out2[..val.len()] == val => Ok(()),
            _ => Err("getxattr and getxattrat disagree about the same attribute"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_setxattrat_getxattrat_round_trip
);

/// `listxattrat` and `removexattrat`, and that remove really removed it.
fn smoke_abi_fsx2_listxattrat_removexattrat() -> TestResult {
    const AT_FDCWD: u64 = (-100i64) as u64;
    with_memfs("/xat2", "xat2", &[("f", b"hi")], || {
        let path = b"/xat2/f\0";
        let name = b"user.gone\0";
        let val = b"v";
        let mut args = [0u8; 16];
        args[0..8].copy_from_slice(&(val.as_ptr() as u64).to_ne_bytes());
        args[8..12].copy_from_slice(&(val.len() as u32).to_ne_bytes());
        if call(
            Syscall::Setxattrat.raw(),
            SyscallArgs {
                arg0: AT_FDCWD,
                arg1: path.as_ptr() as u64,
                arg2: 0,
                arg3: name.as_ptr() as u64,
                arg4: args.as_ptr() as u64,
                arg5: 16,
            },
        ) != Some(0)
        {
            return Err("setxattrat setup should succeed");
        }
        let mut list = [0u8; 128];
        let listed = match call(
            Syscall::Listxattrat.raw(),
            SyscallArgs {
                arg0: AT_FDCWD,
                arg1: path.as_ptr() as u64,
                arg2: 0,
                arg3: list.as_mut_ptr() as u64,
                arg4: list.len() as u64,
                ..Default::default()
            },
        ) {
            Some(n) if n > 0 => n as usize,
            _ => return Err("listxattrat should report the attribute names"),
        };
        if !list[..listed].windows(9).any(|w| w == b"user.gone") {
            return Err("listxattrat did not list the attribute that was set");
        }
        if call(
            Syscall::Removexattrat.raw(),
            SyscallArgs {
                arg0: AT_FDCWD,
                arg1: path.as_ptr() as u64,
                arg2: 0,
                arg3: name.as_ptr() as u64,
                ..Default::default()
            },
        ) != Some(0)
        {
            return Err("removexattrat should remove the attribute");
        }
        // ENODATA, not 0: the name must actually be gone.
        let mut out = [0u8; 8];
        let mut gargs = [0u8; 16];
        gargs[0..8].copy_from_slice(&(out.as_mut_ptr() as u64).to_ne_bytes());
        gargs[8..12].copy_from_slice(&(out.len() as u32).to_ne_bytes());
        match call(
            Syscall::Getxattrat.raw(),
            SyscallArgs {
                arg0: AT_FDCWD,
                arg1: path.as_ptr() as u64,
                arg2: 0,
                arg3: name.as_ptr() as u64,
                arg4: gargs.as_ptr() as u64,
                arg5: 16,
            },
        ) {
            Some(-61) => Ok(()), // -ENODATA
            _ => Err("the attribute survived removexattrat"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_listxattrat_removexattrat);

/// The `struct xattr_args` size rules, which are what let an old kernel
/// refuse a new caller safely.
///
/// ```text
/// if (unlikely(usize < XATTR_ARGS_SIZE_VER0)) return -EINVAL;   /* 16 */
/// if (usize > PAGE_SIZE)                      return -E2BIG;
/// error = copy_struct_from_user(&args, sizeof(args), uargs, usize);
/// ```
///
/// and `copy_struct_from_user` requires every byte past the struct this
/// kernel knows to be zero, answering -E2BIG otherwise. That last rule is
/// the safety property: a caller who sets a field this kernel would ignore
/// is told so rather than having it silently dropped.
fn smoke_abi_fsx2_xattrat_args_size_rules() -> TestResult {
    const AT_FDCWD: u64 = (-100i64) as u64;
    with_memfs("/xat3", "xat3", &[("f", b"hi")], || {
        let path = b"/xat3/f\0";
        let name = b"user.k\0";
        let val = b"v";
        // A 24-byte struct: the 16 this kernel knows, plus 8 trailing.
        let mut args = [0u8; 24];
        args[0..8].copy_from_slice(&(val.as_ptr() as u64).to_ne_bytes());
        args[8..12].copy_from_slice(&(val.len() as u32).to_ne_bytes());
        let args_ptr = args.as_ptr() as u64;
        let mk = |usize_bytes: u64| SyscallArgs {
            arg0: AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: 0,
            arg3: name.as_ptr() as u64,
            arg4: args_ptr,
            arg5: usize_bytes,
        };
        // Below VER0 — a struct too small to hold the fields it must.
        if call(Syscall::Setxattrat.raw(), mk(15)) != Some(EINVAL) {
            return Err("a usize below XATTR_ARGS_SIZE_VER0 must be -EINVAL");
        }
        // Past PAGE_SIZE.
        if call(Syscall::Setxattrat.raw(), mk(4097)) != Some(E2BIG) {
            return Err("a usize above PAGE_SIZE must be -E2BIG");
        }
        // 24 bytes with an all-zero tail: accepted, because the fields this
        // kernel does not know are unset.
        if call(Syscall::Setxattrat.raw(), mk(24)) != Some(0) {
            return Err("a zeroed trailing region must be accepted");
        }
        // The same 24 bytes with something set in the tail: refused, rather
        // than dropped.
        args[16] = 1;
        if call(Syscall::Setxattrat.raw(), mk(24)) != Some(E2BIG) {
            return Err("a non-zero trailing region must be -E2BIG, not ignored");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_xattrat_args_size_rules);

/// `at_flags` validation, and `getxattrat`'s extra rule that the struct's
/// `flags` field must be zero.
///
/// `path_setxattrat` opens with
/// `if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0) return
/// -EINVAL;`, and `SYSCALL_DEFINE6(getxattrat)` adds `if (args.flags != 0)
/// return -EINVAL;` — a get has no flags to carry, so a caller reusing a
/// set call's struct is told instead of having the field ignored.
fn smoke_abi_fsx2_xattrat_flag_validation() -> TestResult {
    const AT_FDCWD: u64 = (-100i64) as u64;
    const XATTR_CREATE: u32 = 1;
    with_memfs("/xat4", "xat4", &[("f", b"hi")], || {
        let path = b"/xat4/f\0";
        let name = b"user.k\0";
        let val = b"v";
        let mut args = [0u8; 16];
        args[0..8].copy_from_slice(&(val.as_ptr() as u64).to_ne_bytes());
        args[8..12].copy_from_slice(&(val.len() as u32).to_ne_bytes());
        // An at_flag outside the two legal bits.
        for bad in [0x200u64, 0x800, 0x1_0000] {
            if call(
                Syscall::Setxattrat.raw(),
                SyscallArgs {
                    arg0: AT_FDCWD,
                    arg1: path.as_ptr() as u64,
                    arg2: bad,
                    arg3: name.as_ptr() as u64,
                    arg4: args.as_ptr() as u64,
                    arg5: 16,
                },
            ) != Some(EINVAL)
            {
                return Err("an at_flag outside AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH must be -EINVAL");
            }
        }
        // getxattrat with args.flags set.
        let mut out = [0u8; 8];
        let mut gargs = [0u8; 16];
        gargs[0..8].copy_from_slice(&(out.as_mut_ptr() as u64).to_ne_bytes());
        gargs[8..12].copy_from_slice(&(out.len() as u32).to_ne_bytes());
        gargs[12..16].copy_from_slice(&XATTR_CREATE.to_ne_bytes());
        match call(
            Syscall::Getxattrat.raw(),
            SyscallArgs {
                arg0: AT_FDCWD,
                arg1: path.as_ptr() as u64,
                arg2: 0,
                arg3: name.as_ptr() as u64,
                arg4: gargs.as_ptr() as u64,
                arg5: 16,
            },
        ) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("getxattrat with a non-zero args.flags must be -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_xattrat_flag_validation);

/// `setxattr` follows the final symlink; `lsetxattr` does not.
///
/// `path_setxattrat` derives the lookup from `at_flags`:
///
/// ```text
/// if (!(at_flags & AT_SYMLINK_NOFOLLOW))
///         lookup_flags = LOOKUP_FOLLOW;
/// ```
///
/// so the plain form targets the file a link points at and the `l` form
/// targets the link itself. NARF resolved with `resolve_async_nofollow`
/// whatever the entry point, which made every form behave like the `l`
/// one — the l-forms right by accident and the plain forms wrong, which is
/// the direction that matters: `lsetxattr` exists BECAUSE the default is to
/// follow, so a caller wanting the link had a spelling and a caller wanting
/// the target did not.
///
/// The two attributes are read back through the opposite entry point from
/// the one that wrote them, which is what distinguishes "both wrote
/// somewhere" from "each wrote to its own inode".
fn smoke_abi_fsx2_xattr_follows_symlink_unless_l_form() -> TestResult {
    with_memfs("/xat5", "xat5", &[("target", b"hi")], || {
        let target = b"/xat5/target\0";
        let link = b"/xat5/link\0";
        // An ABSOLUTE target, which is the ordinary shape in a real tree and
        // the one that only the VFS-level walk can follow — the
        // in-filesystem resolver restarts such a target at its own mount
        // root. Getting this case right is why `xattr_at_path` runs
        // `resolve_vfs_symlink_path` rather than leaving the follow to
        // `resolve_async_ext`, which is the same split `open` uses.
        if call_symlink(target.as_ptr() as u64, link.as_ptr() as u64) != Some(0) {
            return Err("symlink setup should succeed");
        }
        // `trusted.*`, not `user.*`: `xattr_permission` allows the user
        // namespace only on regular files and directories, so `user.which`
        // on the LINK would be -EPERM in Linux too and the case would be
        // testing the namespace rule instead of the follow rule. The
        // harness task is privileged, which is what `trusted.*` requires.
        let name = b"trusted.which\0";
        let set = |path: &[u8], val: &[u8], syscall: u32| {
            call(
                syscall,
                SyscallArgs {
                    arg0: path.as_ptr() as u64,
                    arg1: name.as_ptr() as u64,
                    arg2: val.as_ptr() as u64,
                    arg3: val.len() as u64,
                    arg4: 0,
                    ..Default::default()
                },
            )
        };
        // Through the link: the plain form must land on the TARGET.
        if set(link, b"followed", Syscall::Setxattr.raw()) != Some(0) {
            return Err("setxattr through a symlink should succeed");
        }
        // Through the link again, the l form: lands on the LINK.
        if set(link, b"onlink", Syscall::Lsetxattr.raw()) != Some(0) {
            return Err("lsetxattr on a symlink should succeed");
        }
        // Read the target directly. If the plain form had not followed, the
        // two writes would have collided on the link and this would be
        // ENODATA.
        let mut out = [0u8; 32];
        let get = |path: &[u8], buf: &mut [u8], syscall: u32| {
            call(
                syscall,
                SyscallArgs {
                    arg0: path.as_ptr() as u64,
                    arg1: name.as_ptr() as u64,
                    arg2: buf.as_mut_ptr() as u64,
                    arg3: buf.len() as u64,
                    ..Default::default()
                },
            )
        };
        match get(target, &mut out, Syscall::Getxattr.raw()) {
            Some(n) if n == 8 && &out[..8] == b"followed" => {}
            Some(-61) => return Err("setxattr through a symlink did not reach the target"),
            _ => return Err("the target's attribute is not what setxattr wrote"),
        }
        // And the link kept its own, distinct value.
        let mut out2 = [0u8; 32];
        match get(link, &mut out2, Syscall::Lgetxattr.raw()) {
            Some(n) if n == 6 && &out2[..6] == b"onlink" => {}
            _ => return Err("the link's own attribute is not what lsetxattr wrote"),
        }
        // The plain get must follow too, seeing the target's value through
        // the link rather than the link's own.
        let mut out3 = [0u8; 32];
        match get(link, &mut out3, Syscall::Getxattr.raw()) {
            Some(n) if n == 8 && &out3[..8] == b"followed" => Ok(()),
            _ => Err("getxattr through a symlink did not follow to the target"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_xattr_follows_symlink_unless_l_form
);

/// An ABSOLUTE symlink target resolves from the VFS root, not the mount root.
///
/// `fs/namei.c::nd_jump_root` — when `link_path_walk` reaches a symlink whose
/// body starts with '/', the walk restarts at the process root and continues
/// from there, which may leave the filesystem the link lives on entirely.
/// Absolute targets are the common shape in a real tree (`/usr/bin/awk` ->
/// `/etc/alternatives/awk`, and every `/lib` -> `/usr/lib` style merge).
///
/// NARF splits this in two: `resolve_vfs_symlink_path` does the walk at the
/// syscall layer, where the mount table is reachable, and hands a fully
/// resolved path to the per-filesystem resolver. Only the first half can
/// leave the filesystem the link lives on; `resolve_async_ext` restarts an
/// absolute target at its own mount root, which is right for what it can see
/// and wrong for anything else.
///
/// This case drives `open(2)`, which has always run the VFS walk. It is here
/// as the pin for that contract, because the xattr family did NOT run it and
/// so got the mount-root answer — see
/// `smoke_abi_fsx2_xattr_follows_symlink_unless_l_form`.
fn smoke_abi_fsx2_absolute_symlink_target_resolves_from_vfs_root() -> TestResult {
    with_memfs("/absl", "absl", &[("target", b"payload")], || {
        let link = b"/absl/link\0";
        let abs_target = b"/absl/target\0";
        if call_symlink(abs_target.as_ptr() as u64, link.as_ptr() as u64) != Some(0) {
            return Err("symlink setup should succeed");
        }
        // Opening the link must reach the target's contents.
        let fd = match call_open(link.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open through an absolute symlink target should succeed"),
        };
        let mut buf = [0u8; 16];
        match call(
            Syscall::Read.raw(),
            a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
        ) {
            Some(7) if &buf[..7] == b"payload" => {}
            _ => return Err("the absolute symlink did not resolve to its target's contents"),
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        // And a trailing component past the link: `/absl/link` -> `/absl`
        // means `/absl/dirlink/target` must reach `/absl/target`.
        let dirlink = b"/absl/dirlink\0";
        let abs_dir = b"/absl\0";
        if call_symlink(abs_dir.as_ptr() as u64, dirlink.as_ptr() as u64) != Some(0) {
            return Err("directory symlink setup should succeed");
        }
        let through = b"/absl/dirlink/target\0";
        let fd2 = match call_open(through.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open through an absolute directory symlink should succeed"),
        };
        let mut buf2 = [0u8; 16];
        let got = call(
            Syscall::Read.raw(),
            a2(fd2, buf2.as_mut_ptr() as u64, buf2.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd2));
        match got {
            Some(7) if &buf2[..7] == b"payload" => Ok(()),
            _ => Err("components after an absolute symlink were not applied to its target"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_absolute_symlink_target_resolves_from_vfs_root
);

// ── statmount(2) / listmount(2) ───────────────────────────────────────

/// Field offsets in `struct statmount`, from `offsetof` on the real struct.
///
/// The ABI is the layout, and it is not countable by hand: `sb_flags`
/// follows a `__u64` after two `__u32`s, and the `mnt_id_old` pair sits
/// between two `__u64`s, so three fields land after padding. A wrong offset
/// is not a compile error — it is a caller reading a mount id out of the
/// middle of `mnt_attr` — so the test names them independently of the
/// handler, and disagreeing with it is a failure rather than a coincidence.
mod sm {
    pub const SIZE: usize = 512;
    pub const OFF_SIZE: usize = 0x00;
    pub const OFF_MNT_OPTS: usize = 0x04;
    pub const OFF_MASK: usize = 0x08;
    pub const OFF_FS_TYPE: usize = 0x24;
    pub const OFF_MNT_ID: usize = 0x28;
    pub const OFF_MNT_PARENT_ID: usize = 0x30;
    pub const OFF_MNT_ID_OLD: usize = 0x38;
    pub const OFF_MNT_ATTR: usize = 0x40;
    pub const OFF_MNT_ROOT: usize = 0x68;
    pub const OFF_MNT_POINT: usize = 0x6c;
    pub const OFF_SUPPORTED_MASK: usize = 0x90;
}

const STATMOUNT_SB_BASIC: u64 = 0x01;
const STATMOUNT_MNT_BASIC: u64 = 0x02;
const STATMOUNT_MNT_ROOT: u64 = 0x08;
const STATMOUNT_MNT_POINT: u64 = 0x10;
const STATMOUNT_FS_TYPE: u64 = 0x20;
const STATMOUNT_MNT_OPTS: u64 = 0x80;
const STATMOUNT_SUPPORTED_MASK: u64 = 0x1000;
const MNT_UNIQUE_ID_OFFSET: u64 = 1 << 31;

/// `struct mnt_id_req`: `{ u32 size; u32 mnt_fd; u64 mnt_id; u64 param; u64 mnt_ns_id; }`.
fn mnt_id_req(size: u32, mnt_id: u64, param: u64) -> [u8; 32] {
    let mut b = [0u8; 32];
    b[0..4].copy_from_slice(&size.to_ne_bytes());
    b[8..16].copy_from_slice(&mnt_id.to_ne_bytes());
    b[16..24].copy_from_slice(&param.to_ne_bytes());
    b
}

fn rd_u32(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes(b[off..off + 4].try_into().unwrap())
}
fn rd_u64(b: &[u8], off: usize) -> u64 {
    u64::from_ne_bytes(b[off..off + 8].try_into().unwrap())
}

/// A C string at `off` bytes into the string area (which starts at SIZE).
fn sm_str(buf: &[u8], off: u32) -> &str {
    let start = sm::SIZE + off as usize;
    let end = buf[start..].iter().position(|&c| c == 0).unwrap_or(0) + start;
    core::str::from_utf8(&buf[start..end]).unwrap_or("")
}

/// `listmount` enumerates the mounts under one mount, and `statmount`
/// describes one of them.
///
/// The two are meant to be used together — list, then stat each id — so the
/// case does exactly that rather than testing them apart.
fn smoke_abi_fsx2_listmount_then_statmount() -> TestResult {
    const LSMT_ROOT: u64 = u64::MAX;
    with_memfs("/lsm", "lsm", &[("f", b"hi")], || {
        let req = mnt_id_req(32, LSMT_ROOT, 0);
        let mut ids = [0u64; 64];
        let n = match call(
            Syscall::Listmount.raw(),
            a3(
                req.as_ptr() as u64,
                ids.as_mut_ptr() as u64,
                ids.len() as u64,
                0,
            ),
        ) {
            Some(n) if n > 0 => n as usize,
            _ => return Err("listmount(LSMT_ROOT) should enumerate the mount table"),
        };
        // Every id must be in the unique space, which is what `statmount`
        // will accept — `copy_mnt_id_req` rejects anything at or below the
        // offset so a caller cannot pass a mountinfo id by mistake.
        if ids[..n].iter().any(|&id| id <= MNT_UNIQUE_ID_OFFSET) {
            return Err("listmount reported an id outside the unique id space");
        }
        // Find the mount this case created by statting each id.
        let mask = STATMOUNT_SB_BASIC
            | STATMOUNT_MNT_BASIC
            | STATMOUNT_MNT_POINT
            | STATMOUNT_FS_TYPE
            | STATMOUNT_MNT_ROOT
            | STATMOUNT_MNT_OPTS
            | STATMOUNT_SUPPORTED_MASK;
        let mut found = false;
        for &id in &ids[..n] {
            let sreq = mnt_id_req(32, id, mask);
            let mut buf = [0u8; sm::SIZE + 512];
            if call(
                Syscall::Statmount.raw(),
                a3(
                    sreq.as_ptr() as u64,
                    buf.as_mut_ptr() as u64,
                    buf.len() as u64,
                    0,
                ),
            ) != Some(0)
            {
                return Err("statmount on an id listmount reported should succeed");
            }
            // `mask` reports what was WRITTEN, which is the contract that
            // lets a kernel answer partially instead of failing.
            let got = rd_u64(&buf, sm::OFF_MASK);
            if got & STATMOUNT_MNT_BASIC == 0 {
                return Err("statmount did not report MNT_BASIC as written");
            }
            if rd_u64(&buf, sm::OFF_MNT_ID) != id {
                return Err("statmount reported a different mnt_id than it was asked about");
            }
            // The old id is the mountinfo one — the unique id less the offset.
            if u64::from(rd_u32(&buf, sm::OFF_MNT_ID_OLD)) != id - MNT_UNIQUE_ID_OFFSET {
                return Err("mnt_id_old is not the mountinfo id behind mnt_id");
            }
            if rd_u32(&buf, sm::OFF_SIZE) as usize <= sm::SIZE {
                return Err("statmount's size does not account for the string area");
            }
            // mnt_root is the mount's root within its filesystem: "/" for a
            // whole filesystem, the source directory for a bind of a
            // subdirectory ("/subdir" for the mount_bind_subdir smoke's
            // mount, as on Linux). Either way it is absolute.
            if !sm_str(&buf, rd_u32(&buf, sm::OFF_MNT_ROOT)).starts_with('/') {
                return Err("mnt_root should be the mount's root within its filesystem");
            }
            // The parent of a mount is another mount, so its id must also
            // be in the unique space — a 0 here would mean the offset was
            // never applied to the parent.
            if rd_u64(&buf, sm::OFF_MNT_PARENT_ID) <= MNT_UNIQUE_ID_OFFSET {
                return Err("mnt_parent_id is not in the unique id space");
            }
            if sm_str(&buf, rd_u32(&buf, sm::OFF_MNT_POINT)) == "/lsm" {
                found = true;
                // `statmount_fs_type`: `sb->s_type->name`. The case's tree is
                // in-memory, which Linux calls tmpfs; its label is no type.
                if sm_str(&buf, rd_u32(&buf, sm::OFF_FS_TYPE)) != "tmpfs" {
                    return Err("fs_type is not the filesystem type's name");
                }
                // `mnt_opts` is the FILESYSTEM's own option string
                // (`show_options`), which is the column a caller would
                // otherwise have had to parse out of mountinfo. The two
                // string fields must not alias: reading the same offset for
                // both would pass a weaker check.
                if rd_u32(&buf, sm::OFF_MNT_OPTS) == rd_u32(&buf, sm::OFF_MNT_POINT) {
                    return Err("mnt_opts and mnt_point resolve to the same string");
                }
                if got & STATMOUNT_SB_BASIC == 0 {
                    return Err("statmount did not report SB_BASIC as written");
                }
                // `mnt_attr` is the MOUNT_ATTR_* set. Asserted only for THIS
                // mount, which the case created rw with no restrictions —
                // the full boot has read-only mounts of its own, so a check
                // over every listed mount would be asserting a property of
                // the mount table rather than of the code.
                const MOUNT_ATTR_RDONLY: u64 = 0x01;
                const MOUNT_ATTR_NOSUID: u64 = 0x02;
                const MOUNT_ATTR_NODEV: u64 = 0x04;
                const MOUNT_ATTR_NOEXEC: u64 = 0x08;
                let attr = rd_u64(&buf, sm::OFF_MNT_ATTR);
                if attr
                    & (MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV | MOUNT_ATTR_NOEXEC)
                    != 0
                {
                    return Err("mnt_attr reports restrictions this mount was not made with");
                }
                if got & STATMOUNT_SUPPORTED_MASK == 0
                    || rd_u64(&buf, sm::OFF_SUPPORTED_MASK) & STATMOUNT_MNT_BASIC == 0
                {
                    return Err("supported_mask does not advertise a mask that works");
                }
            }
        }
        if !found {
            return Err("listmount did not include the mount this case created");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/statmount",
    smoke_abi_fsx2_listmount_then_statmount
);

/// `statmount` hands out a FUSE mount's type and subtype apart.
///
/// mountinfo's type column is `show_type`: `s_type->name`, then `.` and
/// `s_subtype` when the superblock has one ("fuse.portal"). `statmount`
/// reports the two separately: `STATMOUNT_FS_TYPE` is `s_type->name` alone
/// (`statmount_fs_type`) and `STATMOUNT_FS_SUBTYPE` the subtype
/// (`statmount_fs_subtype`). A superblock without a subtype emits nothing
/// for FS_SUBTYPE, and `statmount_string` then leaves its bit out of the
/// returned mask.
fn smoke_abi_fsx2_statmount_reports_fs_type_and_subtype_apart() -> TestResult {
    const CLONE_NEWNS: u64 = 0x0002_0000;
    const LSMT_ROOT: u64 = u64::MAX;
    const STATMOUNT_FS_SUBTYPE: u64 = 0x0100;
    const OFF_FS_SUBTYPE: usize = 0x78;
    with_setup(|| {
        // A private namespace, so nothing here outlives the case.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) failed");
        }
        let auth = bootstrap_mount_authority();
        let fuse = |subtype: &'static str| {
            let conn =
                narf_lib::tcb_arena::TcbArc::new(narf_filesystem::fuse_conn::FuseConnection::new());
            narf_lib::tcb_arena::TcbArc::new(narf_filesystem::fuse_conn::FuseFs::new(subtype, conn))
                as narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>
        };
        let fixtures: [(
            &str,
            narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance>,
        ); 3] = [
            ("/abi-smst-portal", fuse("portal")),
            ("/abi-smst-fuse", fuse("fuse")),
            (
                "/abi-smst-mem",
                narf_lib::tcb_arena::TcbArc::new(MemFs::new("abi-smst-label")),
            ),
        ];
        for (path, fs) in fixtures {
            if crate::handlers::current_mount_arc(&auth, path, fs).is_err() {
                return Err("could not mount a statmount fixture");
            }
        }
        let mask = STATMOUNT_MNT_POINT
            | STATMOUNT_FS_TYPE
            | STATMOUNT_FS_SUBTYPE
            | STATMOUNT_SUPPORTED_MASK;
        // (returned mask, fs_type, fs_subtype or "", supported_mask) of the
        // mount at `path`, found by paging listmount from the root.
        let stat_at = |path: &str| -> Result<
            (u64, alloc::string::String, alloc::string::String, u64),
            &'static str,
        > {
            let mut cursor = 0u64;
            loop {
                let req = mnt_id_req(32, LSMT_ROOT, cursor);
                let mut ids = [0u64; 64];
                let n = match call(
                    Syscall::Listmount.raw(),
                    a3(
                        req.as_ptr() as u64,
                        ids.as_mut_ptr() as u64,
                        ids.len() as u64,
                        0,
                    ),
                ) {
                    Some(n) if n >= 0 => n as usize,
                    _ => return Err("listmount(LSMT_ROOT) failed"),
                };
                if n == 0 {
                    return Err("listmount did not list a fixture mount");
                }
                for &id in &ids[..n] {
                    let sreq = mnt_id_req(32, id, mask);
                    let mut buf = [0u8; sm::SIZE + 512];
                    if call(
                        Syscall::Statmount.raw(),
                        a3(
                            sreq.as_ptr() as u64,
                            buf.as_mut_ptr() as u64,
                            buf.len() as u64,
                            0,
                        ),
                    ) != Some(0)
                    {
                        return Err("statmount on an id listmount reported failed");
                    }
                    if sm_str(&buf, rd_u32(&buf, sm::OFF_MNT_POINT)) != path {
                        continue;
                    }
                    let got = rd_u64(&buf, sm::OFF_MASK);
                    let fs_type = sm_str(&buf, rd_u32(&buf, sm::OFF_FS_TYPE)).into();
                    let subtype = if got & STATMOUNT_FS_SUBTYPE != 0 {
                        sm_str(&buf, rd_u32(&buf, OFF_FS_SUBTYPE)).into()
                    } else {
                        alloc::string::String::new()
                    };
                    return Ok((got, fs_type, subtype, rd_u64(&buf, sm::OFF_SUPPORTED_MASK)));
                }
                cursor = ids[n - 1];
            }
        };
        let (got, fs_type, subtype, supported) = stat_at("/abi-smst-portal")?;
        if fs_type != "fuse" {
            return Err("statmount's fs_type for fuse.portal is not s_type->name");
        }
        if got & STATMOUNT_FS_SUBTYPE == 0 || subtype != "portal" {
            return Err("statmount did not report the FUSE subtype as fs_subtype");
        }
        if supported & STATMOUNT_FS_SUBTYPE == 0 {
            return Err("supported_mask does not advertise FS_SUBTYPE");
        }
        let (got, fs_type, ..) = stat_at("/abi-smst-fuse")?;
        if fs_type != "fuse" || got & STATMOUNT_FS_SUBTYPE != 0 {
            return Err("a FUSE mount without a subtype reported one");
        }
        let (got, fs_type, ..) = stat_at("/abi-smst-mem")?;
        if fs_type != "tmpfs" || got & STATMOUNT_FS_SUBTYPE != 0 {
            return Err("an in-memory mount is not tmpfs without a subtype");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/statmount-fstype",
    smoke_abi_fsx2_statmount_reports_fs_type_and_subtype_apart
);

/// The returned `mask` says what was written, so an unsupported bit comes
/// back CLEAR rather than failing the call.
///
/// That is Linux's own contract — filesystems vary in what they can supply —
/// and it is what lets NARF answer honestly without faking a field. A caller
/// learns the whole set at once from `supported_mask`.
fn smoke_abi_fsx2_statmount_mask_reports_what_was_written() -> TestResult {
    const STATMOUNT_PROPAGATE_FROM: u64 = 0x04;
    // No kernel assigns this bit yet.
    const STATMOUNT_UNKNOWN: u64 = 1 << 62;
    const LSMT_ROOT: u64 = u64::MAX;
    with_memfs("/lsm2", "lsm2", &[("f", b"hi")], || {
        let req = mnt_id_req(32, LSMT_ROOT, 0);
        let mut ids = [0u64; 8];
        let n = match call(
            Syscall::Listmount.raw(),
            a3(req.as_ptr() as u64, ids.as_mut_ptr() as u64, 8, 0),
        ) {
            Some(n) if n > 0 => n as usize,
            _ => return Err("listmount setup should succeed"),
        };
        let _ = n;
        // Ask for something NARF cannot supply alongside something it can.
        let mask = STATMOUNT_MNT_BASIC
            | STATMOUNT_PROPAGATE_FROM
            | STATMOUNT_UNKNOWN
            | STATMOUNT_SUPPORTED_MASK;
        let sreq = mnt_id_req(32, ids[0], mask);
        let mut buf = [0u8; sm::SIZE];
        if call(
            Syscall::Statmount.raw(),
            a3(
                sreq.as_ptr() as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
                0,
            ),
        ) != Some(0)
        {
            return Err("an unsupported mask bit must not fail the call");
        }
        let got = rd_u64(&buf, sm::OFF_MASK);
        let supplied = STATMOUNT_MNT_BASIC | STATMOUNT_PROPAGATE_FROM;
        if got & supplied != supplied {
            return Err("the supported half of the mask was not written");
        }
        if got & STATMOUNT_UNKNOWN != 0 {
            return Err("statmount claimed to have written a field it cannot supply");
        }
        if rd_u64(&buf, sm::OFF_SUPPORTED_MASK) & STATMOUNT_UNKNOWN != 0 {
            return Err("supported_mask advertises a bit that is not in fact supported");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_statmount_mask_reports_what_was_written
);

/// `copy_mnt_id_req`'s version rules, shared by both syscalls.
///
/// ```text
/// if (unlikely(usize > PAGE_SIZE))            return -E2BIG;
/// if (unlikely(usize < MNT_ID_REQ_SIZE_VER0)) return -EINVAL;   /* 24 */
/// ```
///
/// The ORDER matters and is easy to get backwards: an oversized `size`
/// reports -E2BIG even though it is also not a version this kernel knows.
/// And `mnt_id <= MNT_UNIQUE_ID_OFFSET` is -EINVAL, which is what stops a
/// caller passing a `/proc/self/mountinfo` id and silently addressing a
/// different mount than it meant.
fn smoke_abi_fsx2_mnt_id_req_version_rules() -> TestResult {
    const LSMT_ROOT: u64 = u64::MAX;
    with_memfs("/lsm3", "lsm3", &[("f", b"hi")], || {
        let mut ids = [0u64; 8];
        let mut list = |req: &[u8]| {
            call(
                Syscall::Listmount.raw(),
                a3(req.as_ptr() as u64, ids.as_mut_ptr() as u64, 8, 0),
            )
        };
        // Below VER0.
        if list(&mnt_id_req(23, LSMT_ROOT, 0)) != Some(EINVAL) {
            return Err("a size below MNT_ID_REQ_SIZE_VER0 must be -EINVAL");
        }
        // Past PAGE_SIZE — E2BIG, and decided first.
        if list(&mnt_id_req(4097, LSMT_ROOT, 0)) != Some(E2BIG) {
            return Err("a size above PAGE_SIZE must be -E2BIG");
        }
        // VER0 exactly: the older struct, without mnt_ns_id. Accepted.
        match list(&mnt_id_req(24, LSMT_ROOT, 0)) {
            Some(n) if n > 0 => {}
            _ => return Err("MNT_ID_REQ_SIZE_VER0 must still be accepted"),
        }
        // A mountinfo-space id rather than a unique one.
        if list(&mnt_id_req(32, 2, 0)) != Some(EINVAL) {
            return Err("an id at or below MNT_UNIQUE_ID_OFFSET must be -EINVAL");
        }
        // An id in the right space that names nothing.
        if list(&mnt_id_req(32, MNT_UNIQUE_ID_OFFSET + 99_999, 0)) != Some(-2) {
            return Err("an unknown mount id must be -ENOENT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_mnt_id_req_version_rules);

/// `listmount`'s flag and count limits, and the cursor.
///
/// `req.param` is the last id already seen, so a caller with more mounts
/// than buffer RESUMES rather than restarting — which is the whole reason
/// the call is safe to use against a live mount table. Paging one id at a
/// time must reach exactly the same set as one big call.
fn smoke_abi_fsx2_listmount_flags_limits_and_cursor() -> TestResult {
    const LISTMOUNT_REVERSE: u64 = 1;
    const LSMT_ROOT: u64 = u64::MAX;
    with_memfs("/lsm4", "lsm4", &[("f", b"hi")], || {
        let req = mnt_id_req(32, LSMT_ROOT, 0);
        let mut ids = [0u64; 64];
        let call_list = |flags: u64, nr: u64, req: &[u8], out: &mut [u64]| {
            call(
                Syscall::Listmount.raw(),
                a3(req.as_ptr() as u64, out.as_mut_ptr() as u64, nr, flags),
            )
        };
        // An unknown flag bit.
        if call_list(0x2, 64, &req, &mut ids) != Some(EINVAL) {
            return Err("an unknown listmount flag must be -EINVAL");
        }
        // Past the one-million cap.
        if call_list(0, 1_000_001, &req, &mut ids) != Some(EOVERFLOW) {
            return Err("nr_mnt_ids above the cap must be -EOVERFLOW");
        }
        // The whole list in one call.
        let n = match call_list(0, 64, &req, &mut ids) {
            Some(n) if n > 1 => n as usize,
            _ => return Err("this case needs at least two mounts to page through"),
        };
        let all = ids[..n].to_vec();
        // Now page it one at a time, carrying the cursor.
        let mut paged = alloc::vec::Vec::new();
        let mut cursor = 0u64;
        loop {
            let creq = mnt_id_req(32, LSMT_ROOT, cursor);
            let mut one = [0u64; 1];
            match call_list(0, 1, &creq, &mut one) {
                Some(1) => {
                    paged.push(one[0]);
                    cursor = one[0];
                }
                Some(0) => break,
                _ => return Err("paging with a cursor should keep returning ids"),
            }
            if paged.len() > n {
                return Err("the cursor did not advance — paging would not terminate");
            }
        }
        if paged != all {
            return Err("paging with the cursor reached a different set than one call");
        }
        // Reverse yields the same set, opposite order.
        let mut rids = [0u64; 64];
        let rn = match call_list(LISTMOUNT_REVERSE, 64, &req, &mut rids) {
            Some(c) if c as usize == n => n,
            _ => return Err("reverse listmount should return the same count"),
        };
        let mut reversed = rids[..rn].to_vec();
        reversed.reverse();
        if reversed != all {
            return Err("LISTMOUNT_REVERSE did not return the same set in reverse order");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_listmount_flags_limits_and_cursor
);

/// Each mount is listed once after a `pivot_root` the caller steps back out
/// of: a task pivots the initial mount namespace into a tmpfs and then resets
/// its root to "/" (what `smoke_abi_fsx_pivot_root_pos` left behind before it
/// moved into a mount namespace of its own).
///
/// `pivot_root` moves the old root's mounts to put_old (`attach_mnt`); NARF's
/// path-keyed table holds them twice, as the copies at put_old and the
/// entries they were made from. A reader rooted at "/" is where Linux's
/// `chroot_fs_refs` would never have left it: still in the old root, which
/// reaches neither the new root mount above it nor a second copy of its own
/// tree. `show_mountinfo` (`seq_path_root`) and `do_listmount`
/// (`is_path_reachable`) list the tree its root reaches, so the listings
/// must be what they were plus the mount made since, with unique ids and a
/// cursor that pages them to the end.
///
/// The copies were listed too, doubling the global table: every later case
/// that reads /proc/mounts or mountinfo in one 4 KiB read, or lists 64 ids,
/// stopped finding the mount it had just made.
fn smoke_abi_fsx2_mount_listings_after_a_global_pivot_root() -> TestResult {
    const LSMT_ROOT: u64 = u64::MAX;
    const MNT_DETACH: u64 = 2;
    with_setup(|| {
        let _mountinfo = narf_filesystem::procfs::MountinfoHookGuard::install(
            crate::handlers::proc_ns_mountinfo,
        );
        crate::handlers::__test_root_dir_reset();
        let read_all = |path: &core::ffi::CStr| -> Result<alloc::string::String, &'static str> {
            let fd = match call_open(path.as_ptr() as u64, 0) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("open of a mount listing failed"),
            };
            let mut text = alloc::vec::Vec::new();
            loop {
                let mut chunk = [0u8; 1024];
                match call(
                    Syscall::Read.raw(),
                    a2(fd, chunk.as_mut_ptr() as u64, chunk.len() as u64),
                ) {
                    Some(0) => break,
                    Some(n) if n > 0 => text.extend_from_slice(&chunk[..n as usize]),
                    _ => {
                        let _ = call(Syscall::Close.raw(), a0(fd));
                        return Err("read of a mount listing failed");
                    }
                }
            }
            let _ = call(Syscall::Close.raw(), a0(fd));
            alloc::string::String::from_utf8(text).map_err(|_| "a mount listing is not UTF-8")
        };
        // Every id listmount(LSMT_ROOT) pages out one at a time.
        let list_paged = || -> Result<alloc::vec::Vec<u64>, &'static str> {
            let mut ids = alloc::vec::Vec::new();
            let mut cursor = 0u64;
            loop {
                let req = mnt_id_req(32, LSMT_ROOT, cursor);
                let mut one = [0u64; 1];
                match call(
                    Syscall::Listmount.raw(),
                    a3(req.as_ptr() as u64, one.as_mut_ptr() as u64, 1, 0),
                ) {
                    Some(1) if one[0] > cursor => {
                        ids.push(one[0]);
                        cursor = one[0];
                    }
                    Some(0) => return Ok(ids),
                    _ => return Err("listmount paging returned an id that did not advance"),
                }
                if ids.len() > 100_000 {
                    return Err("listmount paging did not terminate");
                }
            }
        };
        let mount_points = |info: &str| -> alloc::vec::Vec<alloc::string::String> {
            info.lines()
                .filter_map(|line| line.split(' ').nth(4).map(alloc::string::String::from))
                .collect()
        };
        let mount_tmpfs = |target: &core::ffi::CStr| {
            call(
                Syscall::Mount.raw(),
                a4(
                    c"none".as_ptr() as u64,
                    target.as_ptr() as u64,
                    c"tmpfs".as_ptr() as u64,
                    0,
                    0,
                ),
            ) == Some(0)
        };
        let umount = |target: &core::ffi::CStr| {
            let _ = call(
                Syscall::Umount2.raw(),
                a1(target.as_ptr() as u64, MNT_DETACH),
            );
        };

        root_mount_points(&["/abi-pvl-new"]);
        let before = mount_points(&read_all(c"/proc/self/mountinfo")?);
        let before_ids = list_paged()?;
        // The pivot, as smoke_abi_fsx_pivot_root_pos makes it.
        if !mount_tmpfs(c"/abi-pvl-new")
            || call(
                Syscall::Mkdirat.raw(),
                a3(AT_FDCWD, c"/abi-pvl-new/old".as_ptr() as u64, 0o755, 0),
            ) != Some(0)
        {
            return Err("the new root tmpfs and its put_old were not set up");
        }
        let pivoted = call(
            Syscall::PivotRoot.raw(),
            a2(
                c"/abi-pvl-new".as_ptr() as u64,
                c"/abi-pvl-new/old".as_ptr() as u64,
                0,
            ),
        );
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        let result = (|| {
            if pivoted != Some(0) {
                return Err("pivot_root into the tmpfs failed");
            }
            if !mount_tmpfs(c"/abi-pvl-after") {
                return Err("the mount after the pivot failed");
            }
            let after = mount_points(&read_all(c"/proc/self/mountinfo")?);
            if after.iter().any(|path| path.starts_with("/abi-pvl-new")) {
                return Err("mountinfo lists the new root or the copy of the old root at put_old");
            }
            if after
                .iter()
                .filter(|path| *path == "/abi-pvl-after")
                .count()
                != 1
            {
                return Err("mountinfo does not list the mount made after the pivot exactly once");
            }
            if after.len() != before.len() + 1 {
                return Err("mountinfo gained more than the one mount made after the pivot");
            }
            let mounts = read_all(c"/proc/mounts")?;
            let mounts: alloc::vec::Vec<&str> = mounts
                .lines()
                .filter_map(|line| line.split(' ').nth(1))
                .collect();
            if mounts.iter().any(|path| path.starts_with("/abi-pvl-new"))
                || mounts
                    .iter()
                    .filter(|path| **path == "/abi-pvl-after")
                    .count()
                    != 1
            {
                return Err("/proc/mounts does not list each mount once from the caller's root");
            }
            let ids = list_paged()?;
            if ids.len() != before_ids.len() + 1 {
                return Err("listmount gained more than the one mount made after the pivot");
            }
            let mut all = alloc::vec![0u64; ids.len() + 8];
            let req = mnt_id_req(32, LSMT_ROOT, 0);
            let n = call(
                Syscall::Listmount.raw(),
                a3(
                    req.as_ptr() as u64,
                    all.as_mut_ptr() as u64,
                    all.len() as u64,
                    0,
                ),
            );
            if n != Some(ids.len() as i64) || all[..ids.len()] != ids[..] {
                return Err(
                    "paging listmount with its cursor reached a different set than one call",
                );
            }
            Ok(())
        })();
        // Undo the case: the later mount, the old root's attachment at put_old,
        // and the new root tmpfs.
        umount(c"/abi-pvl-after");
        umount(c"/abi-pvl-new/old");
        umount(c"/abi-pvl-new");
        result
    })
}
kernel_test_in!(
    "syscall_abi/pivot-listing",
    smoke_abi_fsx2_mount_listings_after_a_global_pivot_root
);

/// The whole of a procfs mount listing, read until EOF.
fn read_mount_listing(path: &core::ffi::CStr) -> Result<alloc::string::String, &'static str> {
    let fd = match call_open(path.as_ptr() as u64, 0) {
        Some(fd) if fd >= 0 => fd as u64,
        _ => return Err("open of a mount listing failed"),
    };
    let mut text = alloc::vec::Vec::new();
    loop {
        let mut chunk = [0u8; 1024];
        match call(
            Syscall::Read.raw(),
            a2(fd, chunk.as_mut_ptr() as u64, chunk.len() as u64),
        ) {
            Some(0) => break,
            Some(n) if n > 0 => text.extend_from_slice(&chunk[..n as usize]),
            _ => {
                let _ = call(Syscall::Close.raw(), a0(fd));
                return Err("read of a mount listing failed");
            }
        }
    }
    let _ = call(Syscall::Close.raw(), a0(fd));
    alloc::string::String::from_utf8(text).map_err(|_| "a mount listing is not UTF-8")
}

/// Every id `listmount(LSMT_ROOT)` pages out, one per call.
fn listmount_paged_ids() -> Result<alloc::vec::Vec<u64>, &'static str> {
    const LSMT_ROOT: u64 = u64::MAX;
    let mut ids = alloc::vec::Vec::new();
    let mut cursor = 0u64;
    loop {
        let req = mnt_id_req(32, LSMT_ROOT, cursor);
        let mut one = [0u64; 1];
        match call(
            Syscall::Listmount.raw(),
            a3(req.as_ptr() as u64, one.as_mut_ptr() as u64, 1, 0),
        ) {
            Some(1) if one[0] > cursor => {
                ids.push(one[0]);
                cursor = one[0];
            }
            Some(0) => return Ok(ids),
            _ => return Err("listmount paging returned an id that did not advance"),
        }
        if ids.len() > 100_000 {
            return Err("listmount paging did not terminate");
        }
    }
}

/// The same state after a raw registry pop of the topmost mount at put_old
/// and of the new root — the kernel-internal `VfsRegistry::unmount`, which
/// the `userspace/mount` pivot smokes cleaned up with before they used
/// `umount2(MNT_DETACH)` — which takes the old root's attachment but not the
/// mounts that were attached below it.
///
/// Linux cannot get there — `umount_tree` takes an attachment's children
/// with it, and a plain umount of a mount with children is -EBUSY — so the
/// children left behind belong to no tree any root reaches, and no listing
/// shows them. They were listed, one copy of the whole global tree per such
/// smoke (`/new_root/old/proc`, `/new_root2/...`), which is what kept
/// `smoke_abi_fsx_noexec_nodev_are_enforced_and_reported`'s one 4 KiB read
/// of /proc/mounts from reaching the mount it had made.
fn smoke_abi_fsx2_mount_listings_drop_an_orphaned_old_root() -> TestResult {
    with_setup(|| {
        let _mountinfo = narf_filesystem::procfs::MountinfoHookGuard::install(
            crate::handlers::proc_ns_mountinfo,
        );
        crate::handlers::__test_root_dir_reset();
        let mount_points = |info: &str| -> alloc::vec::Vec<alloc::string::String> {
            info.lines()
                .filter_map(|line| line.split(' ').nth(4).map(alloc::string::String::from))
                .collect()
        };
        let pop = |path: &str| {
            let handle = narf_capabilities::Cap::<
                narf_filesystem::MountPoint,
                narf_capabilities::Write,
            >::bootstrap_with(&crate::creator::creator())
            .expect("creator-gated mint (#1538)");
            let _ = registry().unmount(&handle, path);
        };
        root_mount_points(&["/abi-pvo-new"]);
        let before = mount_points(&read_mount_listing(c"/proc/self/mountinfo")?);
        let before_ids = listmount_paged_ids()?;
        let mounted = call(
            Syscall::Mount.raw(),
            a4(
                c"none".as_ptr() as u64,
                c"/abi-pvo-new".as_ptr() as u64,
                c"tmpfs".as_ptr() as u64,
                0,
                0,
            ),
        ) == Some(0);
        if !mounted
            || call(
                Syscall::Mkdirat.raw(),
                a3(AT_FDCWD, c"/abi-pvo-new/old".as_ptr() as u64, 0o755, 0),
            ) != Some(0)
        {
            return Err("the new root tmpfs and its put_old were not set up");
        }
        let pivoted = call(
            Syscall::PivotRoot.raw(),
            a2(
                c"/abi-pvo-new".as_ptr() as u64,
                c"/abi-pvo-new/old".as_ptr() as u64,
                0,
            ),
        );
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        // The smokes' cleanup: the topmost mount at put_old, then the root.
        pop("/abi-pvo-new/old");
        pop("/abi-pvo-new");
        let result = (|| {
            if pivoted != Some(0) {
                return Err("pivot_root into the tmpfs failed");
            }
            let after = mount_points(&read_mount_listing(c"/proc/self/mountinfo")?);
            if after.iter().any(|path| path.starts_with("/abi-pvo-new")) {
                return Err("mountinfo lists mounts left behind by a popped put_old attachment");
            }
            if after != before {
                return Err("mountinfo changed across a pivot whose mounts are all gone");
            }
            let mounts = read_mount_listing(c"/proc/mounts")?;
            if mounts
                .lines()
                .filter_map(|line| line.split(' ').nth(1))
                .any(|path| path.starts_with("/abi-pvo-new"))
            {
                return Err("/proc/mounts lists mounts left behind by a popped put_old attachment");
            }
            if listmount_paged_ids()?.len() != before_ids.len() {
                return Err("listmount lists mounts left behind by a popped put_old attachment");
            }
            Ok(())
        })();
        // Pop what the registry still holds below the old new root, deepest
        // first.
        let mut left: alloc::vec::Vec<alloc::string::String> = registry()
            .list()
            .into_iter()
            .filter(|path| path.starts_with("/abi-pvo-new/"))
            .collect();
        left.sort_by_key(|path| core::cmp::Reverse(path.len()));
        for path in &left {
            pop(path);
        }
        result
    })
}
kernel_test_in!(
    "syscall_abi/pivot-listing",
    smoke_abi_fsx2_mount_listings_drop_an_orphaned_old_root
);

/// `statmount`'s flag validation and the string-area sizing.
///
/// `prepare_kstatmount` answers -EOVERFLOW for a request that asks for a
/// string with no room past the fixed struct, BEFORE the mount is looked up:
///
/// ```text
/// if (ks->mask & STATMOUNT_STRING_REQ) {
///         if (bufsize == sizeof(ks->sm))
///                 return -EOVERFLOW;
/// ```
///
/// STATMOUNT_BY_FD is a legal flag this kernel refuses rather than one it
/// does not know, and the two answers are deliberately different: -EINVAL
/// means "no such flag", -EOPNOTSUPP means "that flag, not here".
fn smoke_abi_fsx2_statmount_flags_and_overflow() -> TestResult {
    const STATMOUNT_BY_FD: u64 = 1;
    const LSMT_ROOT: u64 = u64::MAX;
    with_memfs("/lsm5", "lsm5", &[("f", b"hi")], || {
        let lreq = mnt_id_req(32, LSMT_ROOT, 0);
        let mut ids = [0u64; 8];
        if !matches!(
            call(
                Syscall::Listmount.raw(),
                a3(lreq.as_ptr() as u64, ids.as_mut_ptr() as u64, 8, 0)
            ),
            Some(n) if n > 0
        ) {
            return Err("listmount setup should succeed");
        }
        let id = ids[0];
        let mut buf = [0u8; sm::SIZE + 256];
        let stat = |mask: u64, bufsize: u64, flags: u64, out: &mut [u8]| {
            let req = mnt_id_req(32, id, mask);
            call(
                Syscall::Statmount.raw(),
                a3(req.as_ptr() as u64, out.as_mut_ptr() as u64, bufsize, flags),
            )
        };
        // An unknown flag.
        if stat(STATMOUNT_MNT_BASIC, sm::SIZE as u64, 0x2, &mut buf) != Some(EINVAL) {
            return Err("an unknown statmount flag must be -EINVAL");
        }
        // A known flag this kernel cannot serve.
        if stat(
            STATMOUNT_MNT_BASIC,
            sm::SIZE as u64,
            STATMOUNT_BY_FD,
            &mut buf,
        ) != Some(EOPNOTSUPP)
        {
            return Err("STATMOUNT_BY_FD must be refused as unsupported, not as unknown");
        }
        // A string request with room for the struct only.
        if stat(STATMOUNT_MNT_POINT, sm::SIZE as u64, 0, &mut buf) != Some(EOVERFLOW) {
            return Err("a string request with no room past the struct must be -EOVERFLOW");
        }
        // The same request with room: succeeds, and the non-string half of
        // the mask still works at exactly sizeof(statmount).
        if stat(STATMOUNT_MNT_POINT, buf.len() as u64, 0, &mut buf) != Some(0) {
            return Err("a string request with room should succeed");
        }
        if stat(STATMOUNT_MNT_BASIC, sm::SIZE as u64, 0, &mut buf) != Some(0) {
            return Err("a non-string request at exactly sizeof(statmount) should succeed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_statmount_flags_and_overflow);

// ── cachestat(2) ──────────────────────────────────────────────────────

/// `cachestat` reports the pages of a range that are actually resident.
///
/// For tmpfs this is exact rather than estimated — `FileData::pages` IS the
/// page cache for the inode, so a present key is a resident page and an
/// absent one is a hole. The value of the syscall is entirely in that
/// exactness: a caller uses it to skip a read it can prove is unnecessary,
/// so an over-report makes it skip a read it needed.
fn smoke_abi_fsx2_cachestat_counts_resident_pages() -> TestResult {
    // A three-page file, so the count is a number and not just "nonzero".
    const PAGE: u64 = 4096;
    with_memfs("/cst", "cst", &[("f", b"seed")], || {
        // O_RDWR (2): `can_do_cachestat` accepts a writable descriptor, and
        // the case writes through it anyway.
        let fd = match call_open(c"/cst/f".as_ptr() as u64, 2) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open should succeed"),
        };
        let page = [b'x'; PAGE as usize];
        for i in 0..3u64 {
            if call(
                Syscall::Pwrite64.raw(),
                a3(fd, page.as_ptr() as u64, PAGE, i * PAGE),
            ) != Some(PAGE as i64)
            {
                return Err("seeding three pages should succeed");
            }
        }
        let stat = |off: u64, len: u64| -> Option<[u64; 5]> {
            let range = [off, len];
            let mut out = [0u64; 5];
            match call(
                Syscall::Cachestat.raw(),
                a3(fd, range.as_ptr() as u64, out.as_mut_ptr() as u64, 0),
            ) {
                Some(0) => Some(out),
                _ => None,
            }
        };
        // len == 0 means "to the end", so the whole file: three pages.
        let all = stat(0, 0).ok_or("cachestat over the whole file should succeed")?;
        if all[0] != 3 {
            return Err("cachestat did not count every resident page of the file");
        }
        // tmpfs pages have nowhere to be written back to, so Linux marks
        // them dirty; reporting 0 would say they could be dropped cheaply,
        // which is the one thing never true of them.
        if all[1] != 3 {
            return Err("tmpfs pages must report as dirty — they have no backing store");
        }
        // Nothing is under writeback, and nothing is ever evicted: NARF has
        // no reclaim and no swap, so these are honest zeroes.
        if all[2] != 0 || all[3] != 0 || all[4] != 0 {
            return Err("writeback/evicted must be zero without reclaim or swap");
        }
        // A one-page window really is one page, so the range arithmetic is
        // being applied rather than the whole file being counted every time.
        let one = stat(0, PAGE).ok_or("a one-page range should succeed")?;
        if one[0] != 1 {
            return Err("cachestat ignored the range and counted the whole file");
        }
        // An unaligned range that spans a page boundary covers both pages:
        // `first = off >> PAGE_SHIFT`, `last = (off + len - 1) >> PAGE_SHIFT`.
        let two = stat(PAGE - 1, 2).ok_or("a boundary-spanning range should succeed")?;
        if two[0] != 2 {
            return Err("cachestat mis-rounded a range that spans a page boundary");
        }
        // Entirely past EOF: no pages, and not an error.
        let past = stat(64 * PAGE, PAGE).ok_or("a range past EOF should still succeed")?;
        if past[0] != 0 {
            return Err("cachestat found pages past the end of the file");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_cachestat_counts_resident_pages
);

/// A hole really reads as a hole.
///
/// Written sparsely so the count is strictly less than the range: this is
/// what separates "counts pages" from "reports the range size".
fn smoke_abi_fsx2_cachestat_sees_holes() -> TestResult {
    const PAGE: u64 = 4096;
    with_memfs("/cst2", "cst2", &[("f", b"")], || {
        let fd = match call_open(c"/cst2/f".as_ptr() as u64, 2) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open should succeed"),
        };
        let byte = [b'z'; 1];
        // Pages 0 and 4 only — pages 1..3 are holes.
        for i in [0u64, 4] {
            if call(
                Syscall::Pwrite64.raw(),
                a3(fd, byte.as_ptr() as u64, 1, i * PAGE),
            ) != Some(1)
            {
                return Err("sparse seeding should succeed");
            }
        }
        let range = [0u64, 5 * PAGE];
        let mut out = [0u64; 5];
        if call(
            Syscall::Cachestat.raw(),
            a3(fd, range.as_ptr() as u64, out.as_mut_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("cachestat over a sparse file should succeed");
        }
        if out[0] != 2 {
            return Err("cachestat counted holes as resident pages");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_cachestat_sees_holes);

/// The argument checks, in Linux's order — which is not the order the
/// arguments appear in.
///
/// `SYSCALL_DEFINE4(cachestat)` tests the descriptor, then copies the range,
/// then the file type, then permission, and only THEN `flags`. A caller
/// passing both a bad pointer and a bad flag therefore gets -EFAULT, and
/// checking `flags` first — the obvious way to write it — would answer
/// -EINVAL instead.
fn smoke_abi_fsx2_cachestat_argument_order() -> TestResult {
    // Canonical and in the user half, so `access_ok` passes and the copy is
    // what faults — the same address the other cases in this file use.
    const BAD_PTR: u64 = 0x0001_0000_0000_0000;
    with_memfs("/cst3", "cst3", &[("f", b"hi")], || {
        let fd = match call_open(c"/cst3/f".as_ptr() as u64, 2) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open should succeed"),
        };
        let range = [0u64, 0];
        let mut out = [0u64; 5];
        // A closed descriptor, before anything else is looked at.
        if call(
            Syscall::Cachestat.raw(),
            a3(4242, range.as_ptr() as u64, out.as_mut_ptr() as u64, 0),
        ) != Some(EBADF)
        {
            return Err("cachestat on a closed descriptor must be -EBADF");
        }
        // An unreadable range pointer.
        if call(
            Syscall::Cachestat.raw(),
            a3(fd, BAD_PTR, out.as_mut_ptr() as u64, 0),
        ) != Some(EFAULT)
        {
            return Err("an unreadable cachestat_range must be -EFAULT");
        }
        // A nonzero flag.
        if call(
            Syscall::Cachestat.raw(),
            a3(fd, range.as_ptr() as u64, out.as_mut_ptr() as u64, 1),
        ) != Some(EINVAL)
        {
            return Err("a nonzero cachestat flag must be -EINVAL");
        }
        // Both wrong: the range copy runs first, so -EFAULT wins.
        if call(
            Syscall::Cachestat.raw(),
            a3(fd, BAD_PTR, out.as_mut_ptr() as u64, 1),
        ) != Some(EFAULT)
        {
            return Err("cachestat checked flags before copying the range");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_cachestat_argument_order);

// ── file_getattr(2) / file_setattr(2) ─────────────────────────────────
//
// The syscall form of the `FS_IOC_GETFLAGS`/`FS_IOC_SETFLAGS` ioctl pair,
// added because an ioctl needs an already-open descriptor and these take a
// path. They report the xfs-style `FS_XFLAG_*` word rather than the
// `FS_*_FL` one the ioctl uses, so the two spellings must agree about the
// same inode — which is the assertion that matters.

const FILE_ATTR_SIZE: usize = 24;
const FS_XFLAG_IMMUTABLE: u64 = 0x08;
const FS_XFLAG_APPEND: u64 = 0x10;

fn file_attr_buf(xflags: u64) -> [u8; FILE_ATTR_SIZE] {
    let mut b = [0u8; FILE_ATTR_SIZE];
    b[0..8].copy_from_slice(&xflags.to_ne_bytes());
    b
}

/// Set through `file_setattr`, read back through both `file_getattr` and
/// the `FS_IOC_GETFLAGS` ioctl.
///
/// The cross-check is the point: the syscall speaks `FS_XFLAG_*` and the
/// ioctl speaks `FS_*_FL`, so a mis-mapped bit would round-trip cleanly
/// through the syscall alone and still be wrong.
fn smoke_abi_fsx2_file_setattr_getattr_round_trip() -> TestResult {
    const AT_FDCWD: u64 = (-100i64) as u64;
    const FS_IOC_GETFLAGS: u64 = 0x8008_6601;
    const FS_IMMUTABLE_FL: u32 = 0x10;
    with_memfs("/fattr", "fattr", &[("f", b"hi")], || {
        let path = c"/fattr/f";
        // Set IMMUTABLE through the syscall.
        let set = file_attr_buf(FS_XFLAG_IMMUTABLE);
        let args = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: set.as_ptr() as u64,
            arg3: FILE_ATTR_SIZE as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::FileSetattr.raw(), args) != Some(0) {
            return Err("file_setattr(IMMUTABLE) should succeed");
        }
        // Read it back through the syscall.
        let mut got = [0u8; FILE_ATTR_SIZE];
        let gargs = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: got.as_mut_ptr() as u64,
            arg3: FILE_ATTR_SIZE as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::FileGetattr.raw(), gargs) != Some(0) {
            return Err("file_getattr should succeed");
        }
        let xflags = u64::from_ne_bytes(got[0..8].try_into().unwrap());
        if xflags & FS_XFLAG_IMMUTABLE == 0 {
            return Err("file_getattr did not report the flag file_setattr set");
        }
        if xflags & FS_XFLAG_APPEND != 0 {
            return Err("file_getattr reported a flag that was never set");
        }
        // And through the ioctl, which speaks the OTHER flag word. A
        // mis-mapped bit would pass the syscall round trip and fail here.
        let fd = match call_open(path.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open should succeed"),
        };
        let mut fl = [0u8; 4];
        if call(
            Syscall::Ioctl.raw(),
            a2(fd, FS_IOC_GETFLAGS, fl.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("FS_IOC_GETFLAGS should succeed");
        }
        if u32::from_ne_bytes(fl) & FS_IMMUTABLE_FL == 0 {
            return Err("the ioctl and the syscall disagree about the same inode");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        // Clearing works too, so the set is not one-way.
        let clear = file_attr_buf(0);
        let cargs = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: clear.as_ptr() as u64,
            arg3: FILE_ATTR_SIZE as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::FileSetattr.raw(), cargs) != Some(0) {
            return Err("file_setattr clearing the flag should succeed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_file_setattr_getattr_round_trip
);

/// `mnt_want_write_file`: what changes a file's attributes through a descriptor
/// goes by the mount it was opened on, as it does by path, and ahead of the
/// other checks but the descriptor's own.
fn smoke_abi_fsx2_attributes_by_descriptor_want_a_writable_mount() -> TestResult {
    const AT_EMPTY_PATH: u64 = 0x1000;
    const FS_IOC_SETFLAGS: u64 = 0x4008_6602;
    const NO_FD: u64 = 900;
    const AT: &str = "/fattr-ro";
    with_memfs(AT, "fattr-ro", &[("f", b"hi")], || {
        let path = c"/fattr-ro/f";
        let open = |flags: u32| match call_open(path.as_ptr() as u64, u64::from(flags)) {
            Some(fd) if fd >= 0 => Ok(fd as u64),
            _ => Err("open should succeed"),
        };
        let fd = open(crate::fd::O_RDONLY)?;
        let by_path = open(crate::fd::O_PATH)?;
        let flags = 0u32;
        let attr = file_attr_buf(0);
        let change = |fd: u64| {
            let setattr = SyscallArgs {
                arg0: fd,
                arg1: c"".as_ptr() as u64,
                arg2: attr.as_ptr() as u64,
                arg3: FILE_ATTR_SIZE as u64,
                arg4: AT_EMPTY_PATH,
                ..Default::default()
            };
            [
                call(Syscall::Fchmod.raw(), a1(fd, 0o640)),
                call(Syscall::Fchown.raw(), a2(fd, 5, 6)),
                call(
                    Syscall::Ioctl.raw(),
                    a2(fd, FS_IOC_SETFLAGS, &raw const flags as u64),
                ),
                call(Syscall::FileSetattr.raw(), setattr),
            ]
        };
        let chownat = |fd: u64| {
            let args = SyscallArgs {
                arg0: fd,
                arg1: c"".as_ptr() as u64,
                arg2: 7,
                arg3: 8,
                arg4: AT_EMPTY_PATH,
                ..Default::default()
            };
            call(Syscall::Fchownat.raw(), args)
        };
        let registry = narf_filesystem::registry();
        if !registry.set_flags_at(AT, narf_filesystem::mnt_flags::READONLY) {
            return Err("making the mount read-only failed");
        }
        let refused = change(fd);
        let refused_at = chownat(by_path);
        let none = change(NO_FD);
        if !registry.set_flags_at(AT, 0) {
            return Err("making the mount writable again failed");
        }
        if refused != [Some(EROFS); 4] || refused_at != Some(EROFS) {
            return Err("an attribute change through a read-only mount was not EROFS");
        }
        if none != [Some(EBADF); 4] {
            return Err("an attribute change through no descriptor was not EBADF");
        }
        if change(fd) != [Some(0); 4] || chownat(by_path) != Some(0) {
            return Err("an attribute change through a writable mount failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_attributes_by_descriptor_want_a_writable_mount
);

/// The `usize` and `at_flags` rules.
///
/// ```text
/// if ((at_flags & ~(AT_SYMLINK_NOFOLLOW | AT_EMPTY_PATH)) != 0) return -EINVAL;
/// if (usize > PAGE_SIZE)                                       return -E2BIG;
/// if (usize < FILE_ATTR_SIZE_VER0)                             return -EINVAL;
/// ```
///
/// -E2BIG is decided BEFORE -EINVAL, so an oversized `usize` reports E2BIG
/// even though it is also not a version this kernel knows. And an xflag
/// outside `FS_XFLAGS_MASK` is -EINVAL, while the read-only flags inside it
/// are silently STRIPPED rather than refused — two different answers for two
/// kinds of unsettable bit.
fn smoke_abi_fsx2_file_attr_size_and_flag_rules() -> TestResult {
    const AT_FDCWD: u64 = (-100i64) as u64;
    const FS_XFLAG_HASATTR: u64 = 0x8000_0000; // in FS_XFLAG_RDONLY_MASK
    with_memfs("/fattr2", "fattr2", &[("f", b"hi")], || {
        let path = c"/fattr2/f";
        let buf = file_attr_buf(0);
        let mk = |usize_bytes: u64, at_flags: u64| SyscallArgs {
            arg0: AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: buf.as_ptr() as u64,
            arg3: usize_bytes,
            arg4: at_flags,
            ..Default::default()
        };
        // Below VER0.
        if call(Syscall::FileGetattr.raw(), mk(23, 0)) != Some(EINVAL) {
            return Err("a usize below FILE_ATTR_SIZE_VER0 must be -EINVAL");
        }
        // Past PAGE_SIZE — E2BIG, and decided first.
        if call(Syscall::FileGetattr.raw(), mk(4097, 0)) != Some(E2BIG) {
            return Err("a usize above PAGE_SIZE must be -E2BIG");
        }
        // An at_flag outside the two legal bits.
        if call(Syscall::FileGetattr.raw(), mk(FILE_ATTR_SIZE as u64, 0x200)) != Some(EINVAL) {
            return Err("an at_flag outside AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH must be -EINVAL");
        }
        // An xflag outside FS_XFLAGS_MASK: -EINVAL.
        let bogus = file_attr_buf(0x0004_0000);
        let bargs = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: bogus.as_ptr() as u64,
            arg3: FILE_ATTR_SIZE as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::FileSetattr.raw(), bargs) != Some(EINVAL) {
            return Err("an xflag outside FS_XFLAGS_MASK must be -EINVAL");
        }
        // A read-only xflag INSIDE the mask: stripped, not refused.
        let rdonly = file_attr_buf(FS_XFLAG_HASATTR);
        let rargs = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: rdonly.as_ptr() as u64,
            arg3: FILE_ATTR_SIZE as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::FileSetattr.raw(), rargs) != Some(0) {
            return Err("a read-only xflag must be stripped, not refused");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_file_attr_size_and_flag_rules);

/// AT_EMPTY_PATH names the file behind the descriptor.
///
/// `if (!name && dfd >= 0) { filepath = fd_file(f)->f_path; }` — and
/// AT_FDCWD is NOT a descriptor, so it falls through to the path branch,
/// where the empty lookup names the cwd.
fn smoke_abi_fsx2_file_getattr_empty_path() -> TestResult {
    const AT_FDCWD: u64 = (-100i64) as u64;
    const AT_EMPTY_PATH: u64 = 0x1000;
    with_memfs("/fattr3", "fattr3", &[("f", b"hi")], || {
        let path = c"/fattr3/f";
        let fd = match call_open(path.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open should succeed"),
        };
        let mut got = [0u8; FILE_ATTR_SIZE];
        let args = SyscallArgs {
            arg0: fd,
            arg1: 0, // NULL path
            arg2: got.as_mut_ptr() as u64,
            arg3: FILE_ATTR_SIZE as u64,
            arg4: AT_EMPTY_PATH,
            ..Default::default()
        };
        if call(Syscall::FileGetattr.raw(), args) != Some(0) {
            return Err("file_getattr(fd, NULL, AT_EMPTY_PATH) should succeed");
        }
        // A closed descriptor takes the same arm and is -EBADF.
        let bad = SyscallArgs {
            arg0: 4242,
            arg1: 0,
            arg2: got.as_mut_ptr() as u64,
            arg3: FILE_ATTR_SIZE as u64,
            arg4: AT_EMPTY_PATH,
            ..Default::default()
        };
        if call(Syscall::FileGetattr.raw(), bad) != Some(EBADF) {
            return Err("AT_EMPTY_PATH on a closed descriptor must be -EBADF");
        }
        // AT_FDCWD is not a descriptor, so it falls through to
        // `filename_lookup(AT_FDCWD, NULL, ...)` — whose empty walk names
        // the cwd, a directory, which has (empty) flags. Linux 6.18 answers
        // 0 here, not EBADF.
        let dir = c"/fattr3";
        if call(Syscall::Chdir.raw(), a0(dir.as_ptr() as u64)) != Some(0) {
            return Err("chdir to the test mount should succeed");
        }
        let cwd = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: 0,
            arg2: got.as_mut_ptr() as u64,
            arg3: FILE_ATTR_SIZE as u64,
            arg4: AT_EMPTY_PATH,
            ..Default::default()
        };
        if call(Syscall::FileGetattr.raw(), cwd) != Some(0) {
            return Err("AT_FDCWD with a NULL path + AT_EMPTY_PATH must name the cwd");
        }
        // An O_PATH descriptor is not handed out by `fdget`: -EBADF.
        const O_PATH: u64 = 0o10000000;
        let opath = match call_open(path.as_ptr() as u64, O_PATH) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open(O_PATH) should succeed"),
        };
        let via_opath = SyscallArgs {
            arg0: opath,
            arg1: 0,
            arg2: got.as_mut_ptr() as u64,
            arg3: FILE_ATTR_SIZE as u64,
            arg4: AT_EMPTY_PATH,
            ..Default::default()
        };
        if call(Syscall::FileGetattr.raw(), via_opath) != Some(EBADF) {
            return Err("file_getattr on an O_PATH descriptor must be -EBADF");
        }
        let _ = call(Syscall::Close.raw(), a0(opath));
        // `at_flags` is checked before `usize`: EINVAL, not E2BIG.
        let both_bad = SyscallArgs {
            arg0: AT_FDCWD,
            arg1: path.as_ptr() as u64,
            arg2: got.as_mut_ptr() as u64,
            arg3: 8000,
            arg4: 0x8000,
            ..Default::default()
        };
        if call(Syscall::FileGetattr.raw(), both_bad) != Some(EINVAL) {
            return Err("a bad at_flags must be -EINVAL ahead of an oversized usize");
        }
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_file_getattr_empty_path);

// ── Extended attribute exact error precedence ────────────────────────
fn smoke_abi_fsx2_xattr_exact_errnos() -> TestResult {
    with_memfs("/xat_exact", "xat_exact", &[("f", b"hello")], || {
        let path = b"/xat_exact/f\0";
        let empty_name = b"\0";
        let valid_name = b"user.testattr\0";
        let unsupported_prefix = b"foo.bar\0";
        let val = b"attrvalue";
        let mut out = [0u8; 32];

        // 1. Empty name returns -ERANGE (not -EINVAL, not -ENOENT)
        let set_empty = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: empty_name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), set_empty) != Some(ERANGE) {
            return Err("setxattr with empty name must return -ERANGE");
        }

        let get_empty = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: empty_name.as_ptr() as u64,
            arg2: out.as_mut_ptr() as u64,
            arg3: out.len() as u64,
            ..Default::default()
        };
        if call(Syscall::Getxattr.raw(), get_empty) != Some(ERANGE) {
            return Err("getxattr with empty name must return -ERANGE");
        }

        let remove_empty = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: empty_name.as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Removexattr.raw(), remove_empty) != Some(ERANGE) {
            return Err("removexattr with empty name must return -ERANGE");
        }

        // fgetxattr with empty name on a bad fd reports -ERANGE before -EBADF
        let fget_empty = SyscallArgs {
            arg0: 9999,
            arg1: empty_name.as_ptr() as u64,
            arg2: out.as_mut_ptr() as u64,
            arg3: out.len() as u64,
            ..Default::default()
        };
        if call(Syscall::Fgetxattr.raw(), fget_empty) != Some(ERANGE) {
            return Err("fgetxattr(bad_fd, \"\") must return -ERANGE");
        }

        // 2. Unknown flags to setxattr returns -EINVAL
        let set_bad_flags = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: valid_name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0x80,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), set_bad_flags) != Some(EINVAL) {
            return Err("setxattr with unknown flags must return -EINVAL");
        }

        // 3. XATTR_REPLACE on missing attribute returns -ENODATA
        let set_replace_missing = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: valid_name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: XATTR_REPLACE,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), set_replace_missing) != Some(ENODATA) {
            return Err("setxattr XATTR_REPLACE on missing attr must return -ENODATA");
        }

        // 4. Create attribute with XATTR_CREATE (succeeds)
        let set_create = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: valid_name.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: XATTR_CREATE,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), set_create) != Some(0) {
            return Err("setxattr XATTR_CREATE on missing attr should return 0");
        }

        // 5. XATTR_CREATE on existing attribute returns -EEXIST
        if call(Syscall::Setxattr.raw(), set_create) != Some(EEXIST) {
            return Err("setxattr XATTR_CREATE on existing attr must return -EEXIST");
        }

        // 6. Unsupported namespace prefix returns -EOPNOTSUPP
        let set_unsupported = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: unsupported_prefix.as_ptr() as u64,
            arg2: val.as_ptr() as u64,
            arg3: val.len() as u64,
            arg4: 0,
            ..Default::default()
        };
        if call(Syscall::Setxattr.raw(), set_unsupported) != Some(EOPNOTSUPP) {
            return Err("setxattr with unsupported namespace must return -EOPNOTSUPP");
        }

        let get_unsupported = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: unsupported_prefix.as_ptr() as u64,
            arg2: out.as_mut_ptr() as u64,
            arg3: out.len() as u64,
            ..Default::default()
        };
        if call(Syscall::Getxattr.raw(), get_unsupported) != Some(EOPNOTSUPP) {
            return Err("getxattr with unsupported namespace must return -EOPNOTSUPP");
        }

        // 7. getxattr with size == 0 returns the attribute value length without writing buffer
        let get_size_zero = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: valid_name.as_ptr() as u64,
            arg2: 0,
            arg3: 0,
            ..Default::default()
        };
        if call(Syscall::Getxattr.raw(), get_size_zero) != Some(val.len() as i64) {
            return Err("getxattr with size==0 should return the value length");
        }

        // 8. getxattr with undersized buffer (size > 0 && size < value_len) returns -ERANGE
        let get_undersized = SyscallArgs {
            arg0: path.as_ptr() as u64,
            arg1: valid_name.as_ptr() as u64,
            arg2: out.as_mut_ptr() as u64,
            arg3: 2, // val is 9 bytes
            ..Default::default()
        };
        if call(Syscall::Getxattr.raw(), get_undersized) != Some(ERANGE) {
            return Err("getxattr with undersized buffer must return -ERANGE");
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_xattr_exact_errnos);

// ── umount2: the busy test, MNT_DETACH, and UMOUNT_NOFOLLOW ───────────
//
// `fs/namespace.c::do_umount` answers -EBUSY unless the caller asked for a
// lazy (MNT_DETACH) or forced (MNT_FORCE) unmount. NARF's pop-by-path was
// unconditional, so the three flags were accepted and dropped: a mount came
// out from under whoever was still using it, and said 0.

const MNT_FORCE: u64 = 1;
const MNT_DETACH: u64 = 1 << 1;
const UMOUNT_NOFOLLOW: u64 = 1 << 3;

fn mount_tmpfs_at(target: &[u8]) -> Result<(), &'static str> {
    let source = b"none\0";
    let fstype = b"tmpfs\0";
    let args = SyscallArgs {
        arg0: source.as_ptr() as u64,
        arg1: target.as_ptr() as u64,
        arg2: fstype.as_ptr() as u64,
        ..Default::default()
    };
    if call(Syscall::Mount.raw(), args) != Some(0) {
        return Err("tmpfs setup mount failed");
    }
    Ok(())
}

fn mounted_at(path: &str) -> bool {
    narf_filesystem::registry().list().iter().any(|m| m == path)
}

/// A mount with another mount beneath it is busy: Linux's
/// `propagate_mount_busy` counts the child's hold on its mountpoint.
/// MNT_DETACH takes the whole subtree instead, as `umount_tree` does.
fn smoke_abi_fsx2_umount_submount_is_busy_until_detach() -> TestResult {
    with_setup(|| {
        let root = b"/abi-umount-busy\0";
        let inner = b"/abi-umount-busy/inner\0";
        mount_tmpfs_at(root)?;
        if call(Syscall::Mkdir.raw(), a2(inner.as_ptr() as u64, 0o755, 0)) != Some(0) {
            return Err("submount directory creation failed");
        }
        mount_tmpfs_at(inner)?;

        let verdict = match call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, 0)) {
            Some(v) if v == EBUSY => Ok(()),
            Some(0) => Err("umount2 of a mount with a submount must not succeed"),
            _ => Err("umount2 over a submount: want -EBUSY"),
        };
        // MNT_FORCE bypasses the busy test too — check the flag is read, then
        // use MNT_DETACH for the real teardown.
        let forced = match call(Syscall::Umount2.raw(), a1(inner.as_ptr() as u64, MNT_FORCE)) {
            Some(0) => Ok(()),
            _ => Err("umount2(MNT_FORCE) of an idle mount should succeed"),
        };
        mount_tmpfs_at(inner)?;
        let detached = match call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, MNT_DETACH)) {
            Some(0) if !mounted_at("/abi-umount-busy") && !mounted_at("/abi-umount-busy/inner") => {
                Ok(())
            }
            Some(0) => Err("MNT_DETACH left the submount parented on a popped mount"),
            _ => Err("umount2(MNT_DETACH) over a submount should succeed"),
        };
        let _ = call(
            Syscall::Umount2.raw(),
            a1(inner.as_ptr() as u64, MNT_DETACH),
        );
        let _ = call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, MNT_DETACH));
        verdict.and(forced).and(detached)
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_umount_submount_is_busy_until_detach
);

/// An open file on the mount is the other reference Linux counts
/// (`file->f_path.mnt`): busy while the descriptor lives, free once it is
/// closed.
fn smoke_abi_fsx2_umount_open_file_is_busy() -> TestResult {
    with_setup(|| {
        const O_CREAT: u64 = 0o100;
        const O_RDWR: u64 = 2;
        let root = b"/abi-umount-fd\0";
        let file = b"/abi-umount-fd/held\0";
        mount_tmpfs_at(root)?;
        let fd = match call(
            Syscall::Openat.raw(),
            a3(
                (-100i64) as u64,
                file.as_ptr() as u64,
                O_CREAT | O_RDWR,
                0o644,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("creating a file on the tmpfs failed"),
        };
        let held = match call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, 0)) {
            Some(v) if v == EBUSY => Ok(()),
            Some(0) => Err("umount2 unmounted a filesystem with an open file on it"),
            _ => Err("umount2 with an open file on the mount: want -EBUSY"),
        };
        if call(Syscall::Close.raw(), a0(fd)) != Some(0) {
            return Err("closing the held file failed");
        }
        let freed = match call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, 0)) {
            Some(0) if !mounted_at("/abi-umount-fd") => Ok(()),
            _ => Err("umount2 should succeed once the last file is closed"),
        };
        let _ = call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, MNT_DETACH));
        held.and(freed)
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_umount_open_file_is_busy);

/// So is the fd that `open_tree` makes of a place without a copy.
fn smoke_abi_fsx2_umount_open_tree_is_busy() -> TestResult {
    with_setup(|| {
        const AT_EMPTY_PATH: u64 = 0x1000;
        let root = b"/abi-umount-tree\0";
        mount_tmpfs_at(root)?;
        let umount = |flags| call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, flags));
        let close = |fd: i64| call(Syscall::Close.raw(), a0(fd as u64)) == Some(0);
        let result = (|| {
            let Some(dir) = call_open(root.as_ptr() as u64, 0).filter(|fd| *fd >= 0) else {
                return Err("opening the mount failed");
            };
            let args = a2(dir as u64, c"".as_ptr() as u64, AT_EMPTY_PATH);
            let tree = call(Syscall::OpenTree.raw(), args);
            let closed = close(dir);
            let Some(tree) = tree.filter(|fd| *fd >= 0 && closed) else {
                return Err("open_tree of an open directory failed");
            };
            let held = umount(0);
            if !close(tree) {
                return Err("closing the fd failed");
            }
            if held != Some(EBUSY) {
                return Err("umount2 with an open_tree fd on the mount: want -EBUSY");
            }
            if umount(0) != Some(0) {
                return Err("umount2 should succeed once the fd is closed");
            }
            Ok(())
        })();
        let _ = umount(MNT_DETACH);
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_fsx2_umount_open_tree_is_busy);

/// `user_path_at` follows a trailing symlink unless UMOUNT_NOFOLLOW, so
/// `umount2` through a symlink unmounts what it points at, while the flag
/// resolves the link itself — which is no mount point, hence -EINVAL.
fn smoke_abi_fsx2_umount_follows_symlink_unless_nofollow() -> TestResult {
    with_setup(|| {
        let root = b"/abi-umount-link\0";
        let real = b"/abi-umount-link/mnt\0";
        let alias = b"/abi-umount-link/alias\0";
        mount_tmpfs_at(root)?;
        if call(Syscall::Mkdir.raw(), a2(real.as_ptr() as u64, 0o755, 0)) != Some(0) {
            return Err("symlinked mountpoint creation failed");
        }
        mount_tmpfs_at(real)?;
        let target = b"mnt\0";
        if call_symlink(target.as_ptr() as u64, alias.as_ptr() as u64) != Some(0) {
            return Err("mountpoint alias symlink creation failed");
        }

        let nofollow = match call(
            Syscall::Umount2.raw(),
            a1(alias.as_ptr() as u64, UMOUNT_NOFOLLOW),
        ) {
            Some(v) if v == EINVAL => Ok(()),
            Some(0) => Err("UMOUNT_NOFOLLOW unmounted through a symlink anyway"),
            _ => Err("umount2(symlink, UMOUNT_NOFOLLOW): want -EINVAL"),
        };
        let followed = match call(Syscall::Umount2.raw(), a1(alias.as_ptr() as u64, 0)) {
            Some(0) if !mounted_at("/abi-umount-link/mnt") => Ok(()),
            Some(v) if v == EINVAL => Err("umount2 did not follow the mountpoint symlink"),
            _ => Err("umount2 through a symlink should unmount its target"),
        };
        let _ = call(Syscall::Umount2.raw(), a1(real.as_ptr() as u64, MNT_DETACH));
        let _ = call(Syscall::Umount2.raw(), a1(root.as_ptr() as u64, MNT_DETACH));
        nofollow.and(followed)
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_fsx2_umount_follows_symlink_unless_nofollow
);
