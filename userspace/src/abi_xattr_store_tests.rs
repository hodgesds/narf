// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Where extended attributes are kept: in the file itself, up to a limit, or
//! nowhere.

use crate::abi_test_support::*;

fn fsetxattr(fd: i64, name: &core::ffi::CStr, value: &[u8]) -> Option<i64> {
    call(
        Syscall::Fsetxattr.raw(),
        a4(
            fd as u64,
            name.as_ptr() as u64,
            value.as_ptr() as u64,
            value.len() as u64,
            0,
        ),
    )
}

fn memfd() -> Result<i64, &'static str> {
    call(Syscall::MemfdCreate.raw(), a1(c"xattr".as_ptr() as u64, 0))
        .filter(|&fd| fd >= 0)
        .ok_or("memfd_create failed")
}

/// How long the list of the attributes of `fd` is.
fn flistxattr(fd: i64) -> Option<i64> {
    call(Syscall::Flistxattr.raw(), a2(fd as u64, 0, 0))
}

/// A file that no path leads to has its attributes itself: another one does not
/// have them, and there is a limit to them where no filesystem has one. The list
/// shows `trusted.*` to a caller with CAP_SYS_ADMIN alone. A secret one has none.
fn smoke_abi_xattr_of_a_memfd() -> TestResult {
    with_setup(|| {
        let (one, other) = (memfd()?, memfd()?);
        let get = |fd: i64| {
            call(
                Syscall::Fgetxattr.raw(),
                a3(fd as u64, c"user.k".as_ptr() as u64, 0, 0),
            )
        };
        if fsetxattr(one, c"user.k", b"abc") != Some(0) || get(one) != Some(3) {
            return Err("a memfd does not keep an attribute");
        }
        if get(other) != Some(ENODATA) {
            return Err("a memfd has the attribute of another");
        }
        let mut name = *b"user.000\0";
        for index in 1..=narf_filesystem::simple_xattr::MAX_USER_XATTRS {
            for (digit, scale) in name[5..8].iter_mut().zip([100, 10, 1]) {
                *digit = b'0' + (index / scale % 10) as u8;
            }
            let name = core::ffi::CStr::from_bytes_with_nul(&name).map_err(|_| "fixture")?;
            let full = index == narf_filesystem::simple_xattr::MAX_USER_XATTRS;
            let want = if full { ENOSPC } else { 0 };
            if fsetxattr(one, name, b"") != Some(want) {
                return Err("a memfd takes 128 user attributes and no more");
            }
        }
        let secret = call(Syscall::MemfdSecret.raw(), a0(0))
            .filter(|&fd| fd >= 0)
            .ok_or("memfd_secret failed")?;
        if fsetxattr(secret, c"user.k", b"abc") != Some(EOPNOTSUPP) {
            return Err("fsetxattr on a file of memfd_secret: want -EOPNOTSUPP");
        }
        let trusted = c"trusted.k";
        if fsetxattr(other, trusted, b"v") != Some(0)
            || flistxattr(other) != Some(trusted.to_bytes_with_nul().len() as i64)
        {
            return Err("a trusted attribute is not in the list");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        if flistxattr(other) != Some(0) {
            return Err("the list shows trusted attributes without CAP_SYS_ADMIN");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/xattr", smoke_abi_xattr_of_a_memfd);

/// The `f*xattr` calls act on the open file, whatever the caller's root is, and
/// also once the file has no name.
fn smoke_abi_xattr_of_an_open_file() -> TestResult {
    with_memfs("/abi-xattr", "abi-xattr", &[], || {
        const O_CREAT_RDWR: u64 = 0o102;
        let (jail, file) = (c"/abi-xattr/jail", c"/abi-xattr/jail/f");
        if call_mkdir(jail.as_ptr() as u64, 0o755) != Some(0) {
            return Err("mkdir failed");
        }
        let fd = call_open(file.as_ptr() as u64, O_CREAT_RDWR)
            .filter(|&fd| fd >= 0)
            .ok_or("creating a file failed")?;
        let result = (|| {
            if call(Syscall::Chroot.raw(), a0(jail.as_ptr() as u64)) != Some(0) {
                return Err("chroot failed");
            }
            let inside = c"/f".as_ptr() as u64;
            if fsetxattr(fd, c"user.k", b"abc") != Some(0) {
                return Err("fsetxattr failed in a chroot");
            }
            let by_path = call(
                Syscall::Getxattr.raw(),
                a3(inside, c"user.k".as_ptr() as u64, 0, 0),
            );
            if by_path != Some(3) || flistxattr(fd) != Some(7) {
                return Err("the attribute is not the file's");
            }
            if call_unlink(inside) != Some(0) {
                return Err("unlink failed");
            }
            if fsetxattr(fd, c"user.l", b"") != Some(0) || flistxattr(fd) != Some(14) {
                return Err("an open file without a name has no attributes");
            }
            Ok(())
        })();
        crate::handlers::__test_cwd_reset();
        crate::handlers::__test_root_dir_reset();
        result
    })
}
kernel_test_in!("syscall_abi/xattr", smoke_abi_xattr_of_an_open_file);

/// `xattr_resolve_name`: a filesystem without attributes has a handler for
/// none, so nothing keeps them.
fn smoke_abi_xattr_without_a_store() -> TestResult {
    with_setup(|| {
        let mut pipe = [0i32; 2];
        if call(Syscall::Pipe2.raw(), a1(pipe.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2 failed");
        }
        if fsetxattr(i64::from(pipe[0]), c"trusted.k", b"v") != Some(EOPNOTSUPP) {
            return Err("fsetxattr on a pipe: want -EOPNOTSUPP");
        }
        let proc = bootstrap_mount_authority();
        let made = narf_filesystem::__test_ensure_mount_target_tracked("/abi-xattr-proc");
        let mount = registry()
            .mount(&proc, "/abi-xattr-proc", narf_filesystem::procfs::ProcFs)
            .map_err(|_| "mounting procfs failed")?;
        let path = c"/abi-xattr-proc/version".as_ptr() as u64;
        let set = |name: &core::ffi::CStr| {
            call(
                Syscall::Setxattr.raw(),
                a4(path, name.as_ptr() as u64, b"v".as_ptr() as u64, 1, 0),
            )
        };
        let set = [set(c"user.k"), set(c"trusted.k")];
        let get = call(
            Syscall::Getxattr.raw(),
            a3(path, c"user.k".as_ptr() as u64, 0, 0),
        );
        let _ = registry().unmount(&mount, "/abi-xattr-proc");
        narf_filesystem::__test_remove_mount_target(&made);
        if set != [Some(EOPNOTSUPP); 2] {
            return Err("setxattr on a file of procfs: want -EOPNOTSUPP");
        }
        if get != Some(ENODATA) {
            return Err("a file of procfs has an attribute");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/xattr", smoke_abi_xattr_without_a_store);
