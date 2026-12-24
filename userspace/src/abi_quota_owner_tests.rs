// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — who administers the quotas of a filesystem
//! (`check_quotactl_permission`): `capable(CAP_SYS_ADMIN)`, which the owner of
//! a user namespace does not have, for whatever is not one's own.

use core::ffi::CStr;

use crate::abi_test_support::*;

const Q_GETINFO: u64 = 0x0080_0005;
const Q_GETQUOTA: u64 = 0x0080_0007;
const Q_SETQUOTA: u64 = 0x0080_0008;
const QIF_BLIMITS: u64 = 1;
const CLONE_NEWNS: u64 = 0x0002_0000;
const CLONE_NEWUSER: u64 = 0x1000_0000;

const MOUNT: &str = "/abi-quota-owner";
const ROOT: &CStr = c"/abi-quota-owner";
const USER: u32 = 1000;
const OTHER: u32 = 4242;

/// What `command` answers about the user `id`, by the path of the filesystem
/// and by `fd`, a descriptor on it. Q_SETQUOTA sets a limit of 8 blocks.
fn quota(fd: u64, command: u64, id: u32) -> [Option<i64>; 2] {
    // `struct if_dqblk`: the hard limit is first, `dqb_valid` last.
    let mut limits = [0u64; 9];
    limits[0] = 8;
    limits[8] = QIF_BLIMITS;
    let command = command << 8;
    let (id, limits) = (u64::from(id), limits.as_mut_ptr() as u64);
    [
        call(
            Syscall::Quotactl.raw(),
            a3(command, ROOT.as_ptr() as u64, id, limits),
        ),
        call(Syscall::QuotactlFd.raw(), a3(fd, command, id, limits)),
    ]
}

fn smoke_abi_quota_belongs_to_the_host() -> TestResult {
    const DONE: [Option<i64>; 2] = [Some(0); 2];
    const REFUSED: [Option<i64>; 2] = [Some(EPERM); 2];
    let result = with_tmpfs(MOUNT, "usrquota,size=1M", || {
        let fd = match call_open(ROOT.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("opening the filesystem failed"),
        };
        for id in [USER, OTHER] {
            if quota(fd, Q_SETQUOTA, id) != DONE || quota(fd, Q_GETQUOTA, id) != DONE {
                return Err("the host's root does not administer the quotas");
            }
        }

        crate::handlers::__test_set_fsids(FAKE_TASK, USER, USER);
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        if quota(fd, Q_GETQUOTA, USER) != DONE || quota(fd, Q_GETINFO, 0) != DONE {
            return Err("a user may not see their own quota");
        }
        if quota(fd, Q_GETQUOTA, OTHER) != REFUSED || quota(fd, Q_SETQUOTA, USER) != REFUSED {
            return Err("a user administers a quota");
        }
        // What is on no mount has no quotas, whoever asks.
        let mut pipe = [0i32; 2];
        if call(Syscall::Pipe2.raw(), a1(pipe.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 failed");
        }
        if quota(pipe[0] as u64, Q_GETQUOTA, OTHER)[1] != Some(ENOSYS) {
            return Err("a pipe is taken for a filesystem with quotas");
        }

        // All capabilities, in a namespace that owns its mounts.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER | CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWUSER | CLONE_NEWNS) failed");
        }
        if quota(fd, Q_GETINFO, 0) != DONE {
            return Err("Q_GETINFO asks for a privilege");
        }
        for id in [USER, OTHER, 0] {
            if quota(fd, Q_GETQUOTA, id) != REFUSED || quota(fd, Q_SETQUOTA, id) != REFUSED {
                return Err("the owner of a user namespace administers the host's quotas");
            }
        }
        Ok(())
    });
    crate::handlers::__test_uidgid_reset();
    crate::handlers::__test_caps_reset();
    result
}
kernel_test_in!("syscall_abi/quota", smoke_abi_quota_belongs_to_the_host);
