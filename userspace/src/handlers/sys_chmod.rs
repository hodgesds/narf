// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// Legacy `chmod(path, mode)`. Reshaped into the `fchmodat(AT_FDCWD,
/// path, mode, 0)` argument order and forwarded to [`sys_fchmodat`], so
/// a `chmod` PERSISTS the mode (file: `FileOps::set_perms`; directory:
/// `DirOps::set_dir_mode`) and a later `stat` reflects it. musl builds
/// its `chmod(3)` on top of `fchmodat`, but a program (or a NARF-native
/// caller) that issues the bare `chmod(2)` number must round-trip the
/// mode too — systemd-tmpfiles `z`/`Z` (file) and `d`/`D` (dir) lines
/// chmod a path and then stat it to confirm.
pub(crate) fn sys_chmod(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    // Legacy ABI: chmod(path, mode) — arg0 = path ptr, arg1 = mode.
    // sys_fchmodat reads arg1 = path ptr, arg2 = mode, arg0 = dirfd.
    struct Reshape<'a> {
        inner: &'a mut dyn TrapContext,
        args: SyscallArgs,
    }
    impl<'a> TrapContext for Reshape<'a> {
        fn args(&self) -> &SyscallArgs {
            &self.args
        }
        fn set_return(&mut self, ret: SyscallReturn) {
            self.inner.set_return(ret);
        }
        fn pending_return(&self) -> Option<SyscallReturn> {
            self.inner.pending_return()
        }
        crate::syscall::forward_trap_context!(inner);
    }
    let proxy_args = SyscallArgs {
        arg0: (-100i64) as u64, // dirfd = AT_FDCWD (legacy chmod).
        arg1: args.arg0,        // path ptr.
        arg2: args.arg1,        // mode.
        arg3: 0,
        arg4: 0,
        arg5: 0,
    };
    let mut proxy = Reshape {
        inner: ctx,
        args: proxy_args,
    };
    sys_fchmodat(&mut proxy);
}
