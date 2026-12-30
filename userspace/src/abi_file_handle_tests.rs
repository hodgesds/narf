// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — the rules of `name_to_handle_at(2)` and
//! `open_by_handle_at(2)` that go beyond a file and its handle: the flags in the
//! type of a handle, which descriptor it is looked up from, who may do that without
//! `CAP_DAC_READ_SEARCH`, and the handles of files that no path leads to
//! (`fs/fhandle.c`, `fs/pidfs.c`, `fs/nsfs.c`).

use core::ffi::CStr;

use crate::abi_test_support::*;

const AT_EMPTY_PATH: u64 = 0x1000;
const AT_HANDLE_MNT_ID_UNIQUE: u64 = 0x001;
const AT_HANDLE_CONNECTABLE: u64 = 0x002;
const AT_HANDLE_FID: u64 = 0x200;
const FD_PIDFS_ROOT: u64 = -10002i64 as u64;
const FILEID_KERNFS: i32 = 0xfe;
const FILEID_INO64_GEN: i32 = 0x81;
const O_RDWR: u64 = 0o2;
const O_NONBLOCK: u64 = 0o4000;
const O_DIRECTORY: u64 = 0o200000;
const O_CLOEXEC: u64 = 0o2000000;
const O_PATH: u64 = 0o10000000;
const F_GETFD: u64 = 1;
const F_GETFL: u64 = 3;

type Step<T = ()> = Result<T, &'static str>;

/// `struct file_handle` with room for the largest one.
#[derive(Clone, Copy, PartialEq)]
struct Handle([u8; 8 + 128]);

impl Handle {
    /// The handle of `path` from `dirfd`, and the mount id.
    fn of(dirfd: u64, path: &CStr, flags: u64) -> Result<(Self, u64), i64> {
        let mut handle = Self([0; 8 + 128]);
        handle.0[..4].copy_from_slice(&128u32.to_ne_bytes());
        // An `int`, but for `AT_HANDLE_MNT_ID_UNIQUE`.
        let mut mount = [0u8; 8];
        let args = a4(
            dirfd,
            path.as_ptr() as u64,
            handle.0.as_mut_ptr() as u64,
            mount.as_mut_ptr() as u64,
            flags,
        );
        match call(Syscall::NameToHandleAt.raw(), args) {
            Some(0) => Ok((handle, u64::from_ne_bytes(mount))),
            errno => Err(errno.unwrap_or(0)),
        }
    }

    fn kind(&self) -> i32 {
        i32::from_ne_bytes([self.0[4], self.0[5], self.0[6], self.0[7]])
    }

    fn with_kind(mut self, kind: i32) -> Self {
        self.0[4..8].copy_from_slice(&kind.to_ne_bytes());
        self
    }

    fn with_len(mut self, len: u32) -> Self {
        self.0[..4].copy_from_slice(&len.to_ne_bytes());
        self
    }

    /// The first word of `f_handle`: an inode number, or the id of a namespace.
    fn number(&self) -> u64 {
        let mut number = [0u8; 8];
        number.copy_from_slice(&self.0[8..16]);
        u64::from_ne_bytes(number)
    }

    fn open(&self, mount_fd: u64, flags: u64) -> i64 {
        let args = a2(mount_fd, self.0.as_ptr() as u64, flags);
        call(Syscall::OpenByHandleAt.raw(), args).unwrap_or(0)
    }

    /// [`Self::open`], closed again: 0 if that worked.
    fn try_open(&self, mount_fd: u64, flags: u64) -> i64 {
        match self.open(mount_fd, flags) {
            fd if fd >= 0 => {
                close(fd as u64);
                0
            }
            errno => errno,
        }
    }
}

fn open(path: &CStr, flags: u64) -> Step<u64> {
    let fd = call_open(path.as_ptr() as u64, flags).filter(|fd| *fd >= 0);
    fd.map(|fd| fd as u64).ok_or("open failed")
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

fn fcntl(fd: u64, command: u64) -> u64 {
    call(Syscall::Fcntl.raw(), a2(fd, command, 0)).unwrap_or(-1) as u64
}

fn inode_of(fd: u64) -> u64 {
    let mut stat = [0u8; STAT_SIZE];
    let _ = call(Syscall::Fstat.raw(), a1(fd, stat.as_mut_ptr() as u64));
    let mut ino = [0u8; 8];
    ino.copy_from_slice(&stat[8..16]);
    u64::from_ne_bytes(ino)
}

#[cfg(any(feature = "cgroup", feature = "container"))]
fn mkdir(path: &CStr) -> Step {
    match call_mkdir(path.as_ptr() as u64, 0o755) {
        Some(0) => Ok(()),
        _ => Err("mkdir failed"),
    }
}

fn expect(got: i64, want: i64, what: &'static str) -> Step {
    if got == want {
        Ok(())
    } else {
        Err(what)
    }
}

/// `handle_to_path` checks the header of the handle, then the descriptor, and then
/// whether the caller may use a handle at all. `fdget` gives no `O_PATH` file.
fn smoke_abi_file_handle_order_of_checks() -> TestResult {
    with_memfs("/abi-fh", "abi-fh", &[("f", b"hi")], || {
        const CLOSED: u64 = 9999;
        const BAD_PTR: u64 = 0x0001_0000_0000_0000;
        let (handle, _) = Handle::of(0, c"/abi-fh/f", 0).map_err(|_| "a handle")?;
        let bad = call(Syscall::OpenByHandleAt.raw(), a2(CLOSED, BAD_PTR, 0));
        expect(bad.unwrap_or(0), EFAULT, "an unreadable header comes first")?;
        for (handle, what) in [
            (handle.with_len(0), "a handle without bytes"),
            (handle.with_len(129), "a handle that is too long"),
            (handle.with_kind(-1), "a negative type"),
            (
                handle.with_kind(handle.kind() | 0x4_0000),
                "a flag that is none",
            ),
        ] {
            expect(handle.open(CLOSED, 0), EINVAL, what)?;
        }
        for fd in [CLOSED, -1i64 as u64, -10001i64 as u64] {
            expect(handle.open(fd, 0), EBADF, "a descriptor that is not open")?;
        }
        let path = open(c"/abi-fh", O_PATH)?;
        expect(handle.open(path, 0), EBADF, "an O_PATH descriptor")?;
        let mount = open(c"/abi-fh", 0)?;
        expect(handle.try_open(mount, 0), 0, "the mount's directory")?;
        // Bytes that make no whole word are not looked at.
        let whole = u32::from_ne_bytes([handle.0[0], handle.0[1], handle.0[2], handle.0[3]]);
        let odd = handle.with_len(whole + 3).try_open(mount, 0);
        expect(odd, 0, "three bytes more")?;
        let short = handle.with_len(whole - 1).open(mount, 0);
        expect(short, ESTALE, "one byte less")
    })
}
kernel_test_in!("syscall_abi", smoke_abi_file_handle_order_of_checks);

/// `AT_HANDLE_MNT_ID_UNIQUE` tells the 64-bit id of the mount, which `statmount(2)`
/// takes, and a call without it the one in `mountinfo`.
fn smoke_abi_file_handle_unique_mount_id() -> TestResult {
    with_memfs("/abi-fh", "abi-fh", &[("f", b"hi")], || {
        const MNT_UNIQUE_ID_OFFSET: u64 = 1 << 31;
        let id = |flags| Handle::of(0, c"/abi-fh/f", flags).map_or(0, |(_, id)| id);
        let (old, unique) = (id(0), id(AT_HANDLE_MNT_ID_UNIQUE));
        if old == 0 || unique != old + MNT_UNIQUE_ID_OFFSET {
            return Err("the unique id of the mount is another one");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_file_handle_unique_mount_id);

/// `exportfs_can_encode_fh`: what the handles of each filesystem are good for.
fn smoke_abi_file_handle_filesystems() -> TestResult {
    use crate::file_handle::{exports, Exports};
    for (name, want) in [
        ("abi-fh", Exports::File),
        ("proc", Exports::Identity),
        ("ramfs", Exports::Identity),
        ("configfs", Exports::Identity),
        ("minix", Exports::Identity),
    ] {
        if exports(&MemFs::new(name)) != want {
            return TestResult::Fail("a filesystem has the wrong export operations");
        }
    }
    with_memfs("/abi-fh", "abi-fh", &[("f", b"hi")], || {
        // `shmem_export_ops` has no `fh_to_parent`.
        let connectable = Handle::of(0, c"/abi-fh/f", AT_HANDLE_CONNECTABLE).map(drop);
        if connectable != Err(EOPNOTSUPP) {
            return Err("tmpfs has no connectable handles");
        }
        for flags in [AT_HANDLE_FID, AT_EMPTY_PATH] {
            let both = Handle::of(0, c"/abi-fh/f", AT_HANDLE_CONNECTABLE | flags).map(drop);
            if both != Err(EINVAL) {
                return Err("AT_HANDLE_CONNECTABLE goes with neither of the others");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_file_handle_filesystems);

/// A connectable handle says so in its type, and whether it is one of a directory,
/// and opens the file only from a directory above it. cgroupfs has those handles, and
/// also some of its files.
#[cfg(feature = "cgroup")]
fn smoke_abi_file_handle_connectable() -> TestResult {
    const CONNECTABLE: i32 = 0x1_0000;
    const IS_DIR: i32 = 0x2_0000;
    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    setup();
    let _kernel_buffers = crate::handlers::kernel_buffers_guard();
    let cgroupfs = narf_filesystem::cgroupfs::CgroupFs::new();
    let Ok(mount) = registry().mount(&auth, "/abi-fhcg", cgroupfs) else {
        teardown();
        return TestResult::Fail("cgroupfs mount failed");
    };
    let (above, dir, beside) = (
        c"/abi-fhcg/t_fh_a",
        c"/abi-fhcg/t_fh_a/in",
        c"/abi-fhcg/t_fh_b",
    );
    let file = c"/abi-fhcg/t_fh_a/in/cgroup.procs";
    let outcome = (|| {
        for path in [above, dir, beside] {
            mkdir(path)?;
        }
        let from_root = open(c"/abi-fhcg", 0)?;
        let (from_above, from_beside) = (open(above, 0)?, open(beside, 0)?);
        for (path, is_dir) in [(dir, IS_DIR), (file, 0)] {
            let plain = Handle::of(0, path, 0).map_err(|_| "a handle")?.0;
            let handle = Handle::of(0, path, AT_HANDLE_CONNECTABLE);
            let handle = handle.map_err(|_| "a connectable handle")?.0;
            if plain.kind() != FILEID_KERNFS {
                return Err("a handle that nobody asked to be connectable is");
            }
            if handle != plain.with_kind(FILEID_KERNFS | CONNECTABLE | is_dir) {
                return Err("the type of a connectable handle");
            }
            for from in [from_root, from_above] {
                let fd = handle.open(from, 0);
                if fd < 0 || inode_of(fd as u64) != plain.number() {
                    return Err("a connectable handle opened another file, or none");
                }
                close(fd as u64);
            }
            expect(handle.open(from_beside, 0), ESTALE, "not below there")?;
            expect(plain.try_open(from_beside, 0), 0, "anywhere on the mount")?;
        }
        let file = Handle::of(0, file, 0).map_err(|_| "a handle")?.0;
        let as_dir = file.with_kind(FILEID_KERNFS | IS_DIR).open(from_root, 0);
        expect(as_dir, ESTALE, "a file is not the directory of a handle")
    })();
    for path in [dir, above, beside] {
        let _ = call_rmdir(path.as_ptr() as u64);
    }
    let _ = registry().unmount(&mount, "/abi-fhcg");
    teardown();
    outcome.map_or_else(TestResult::Fail, |()| TestResult::Pass)
}
#[cfg(feature = "cgroup")]
kernel_test_in!("syscall_abi", smoke_abi_file_handle_connectable);

/// A pipe has a handle to tell it from others and no more. One of a memfd opens it
/// again from another memfd, for as long as somebody has it.
fn smoke_abi_file_handle_without_a_path() -> TestResult {
    with_setup(|| {
        let mut ends = [0i32; 2];
        let made = call(Syscall::Pipe2.raw(), a1(ends.as_mut_ptr() as u64, 0));
        expect(made.unwrap_or(0), 0, "pipe2")?;
        let pipe = ends[0] as u64;
        if Handle::of(pipe, c"", AT_EMPTY_PATH).map(drop) != Err(EOPNOTSUPP) {
            return Err("a pipe is not found by its handle");
        }
        let fid = Handle::of(pipe, c"", AT_EMPTY_PATH | AT_HANDLE_FID);
        let (fid, mount) = fid.map_err(|_| "a pipe has a handle with AT_HANDLE_FID")?;
        if fid.kind() != FILEID_INO64_GEN || fid.number() != inode_of(pipe) || mount == 0 {
            return Err("the handle of a pipe is not its inode, or on no mount");
        }

        let memfd = || {
            let made = call(Syscall::MemfdCreate.raw(), a1(c"fh".as_ptr() as u64, 0));
            made.filter(|fd| *fd >= 0).ok_or("memfd_create failed")
        };
        let (file, other) = (memfd()? as u64, memfd()? as u64);
        let (handle, _) = Handle::of(file, c"", AT_EMPTY_PATH).map_err(|_| "of a memfd")?;
        let again = handle.open(other, O_RDWR);
        if again < 0 || inode_of(again as u64) != inode_of(file) {
            return Err("the handle of a memfd opened another file, or none");
        }
        expect(handle.open(pipe, 0), ESTALE, "a memfd is not on pipefs")?;
        close(file);
        expect(handle.try_open(other, 0), 0, "it is still open")?;
        close(again as u64);
        expect(handle.open(other, 0), ESTALE, "nobody has it any more")
    })
}
kernel_test_in!("syscall_abi", smoke_abi_file_handle_without_a_path);

/// `pidfs_export_operations`: the handle of a pidfd opens the process again, for
/// whoever has it in its PID namespace.
fn smoke_abi_file_handle_pidfd() -> TestResult {
    with_setup(|| {
        let pidfd = call(Syscall::PidfdOpen.raw(), a1(FAKE_TASK, 0));
        let pidfd = pidfd.filter(|fd| *fd >= 0).ok_or("pidfd_open failed")? as u64;
        let (handle, mount) = Handle::of(pidfd, c"", AT_EMPTY_PATH).map_err(|_| "of a pidfd")?;
        if handle.kind() != FILEID_KERNFS || handle.number() != inode_of(pidfd) || mount == 0 {
            return Err("the handle of a pidfd is not its inode, or on no mount");
        }
        let task = crate::handlers::current_task_id();
        crate::handlers::__test_set_caps(task, 0, 0);
        for from in [FD_PIDFS_ROOT, pidfd] {
            let again = handle.open(from, O_NONBLOCK | O_CLOEXEC);
            if again < 0 || inode_of(again as u64) != inode_of(pidfd) {
                return Err("the handle of a pidfd opened something else, or nothing");
            }
            let again = again as u64;
            if fcntl(again, F_GETFL) & O_NONBLOCK == 0 || fcntl(again, F_GETFD) != 1 {
                return Err("the pidfd does not have the flags of its open");
            }
            close(again);
        }
        let plain = handle.open(FD_PIDFS_ROOT, 0);
        if plain < 0 || fcntl(plain as u64, F_GETFD) != 0 {
            return Err("only O_CLOEXEC makes a pidfd of a handle close-on-exec");
        }
        for flags in [O_DIRECTORY, O_PATH, 0o2000] {
            let refused = handle.open(FD_PIDFS_ROOT, flags);
            expect(refused, EINVAL, "a flag that a pidfd cannot have")?;
        }
        let mut other = handle;
        other.0[8..16].copy_from_slice(&u64::MAX.to_ne_bytes());
        expect(other.open(FD_PIDFS_ROOT, 0), ESTALE, "no such process")?;
        let short = handle.with_len(4).open(FD_PIDFS_ROOT, 0);
        expect(short, ESTALE, "half a handle")
    })
}
kernel_test_in!("syscall_abi", smoke_abi_file_handle_pidfd);

/// `nsfs_export_open`: a namespace is opened from nsfs with the flags of the call.
#[cfg(feature = "container")]
fn smoke_abi_file_handle_namespace() -> TestResult {
    with_memfs("/abi-fh", "abi-fh", &[], || {
        const AT_SYMLINK_FOLLOW: u64 = 0x400;
        const FD_NSFS_ROOT: u64 = -10003i64 as u64;
        const FILEID_NSFS: i32 = 0xf1;
        let namespace = open(c"/proc/self/ns/uts", 0)?;
        let (handle, mount) = Handle::of(namespace, c"", AT_EMPTY_PATH).map_err(|_| "of a ns")?;
        if handle.kind() != FILEID_NSFS || mount == 0 {
            return Err("the handle of a namespace is not nsfs's, or on no mount");
        }
        let by_link = Handle::of(0, c"/proc/self/ns/uts", AT_SYMLINK_FOLLOW);
        if by_link != Ok((handle, mount)) {
            return Err("the link to a namespace has another handle");
        }
        for from in [FD_NSFS_ROOT, namespace] {
            let again = handle.open(from, 0);
            if again < 0 || inode_of(again as u64) != inode_of(namespace) {
                return Err("the handle of a namespace opened something else, or nothing");
            }
            if fcntl(again as u64, F_GETFD) != 0 {
                return Err("only O_CLOEXEC makes a namespace close-on-exec");
            }
            close(again as u64);
        }
        let private = handle.open(FD_NSFS_ROOT, O_CLOEXEC);
        if private < 0 || fcntl(private as u64, F_GETFD) != 1 {
            return Err("O_CLOEXEC was lost");
        }
        expect(handle.open(FD_NSFS_ROOT, O_RDWR), EPERM, "to write to it")?;
        expect(
            handle.open(FD_NSFS_ROOT, O_DIRECTORY),
            ENOTDIR,
            "a directory",
        )?;
        let elsewhere = open(c"/abi-fh", 0)?;
        expect(
            handle.open(elsewhere, 0),
            ESTALE,
            "nsfs is not mounted there",
        )?;
        expect(handle.open(FD_PIDFS_ROOT, 0), ESTALE, "nor is it pidfs")?;
        let short = handle.with_len(12).open(FD_NSFS_ROOT, 0);
        expect(short, ESTALE, "a handle that is too short")?;
        let connectable = handle.with_kind(FILEID_NSFS | 0x1_0000);
        expect(
            connectable.open(FD_NSFS_ROOT, 0),
            ESTALE,
            "one that is connectable",
        )
    })
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi", smoke_abi_file_handle_namespace);

/// `may_decode_fh` without `CAP_DAC_READ_SEARCH` in the initial user namespace: who
/// is privileged over the mount namespace opens directories below `mount_fd` whose
/// owners its user namespace has, unless something is locked in place there.
#[cfg(feature = "container")]
fn smoke_abi_file_handle_in_a_user_namespace() -> TestResult {
    use crate::namespaces::IdMapEntry;
    const CLONE_NEWNS: u64 = 0x0002_0000;
    const CLONE_NEWUSER: u64 = 0x1000_0000;
    const USER: u32 = 1000;
    const O_CREAT: u64 = 0o100;
    with_memfs("/abi-fhns", "abi-fhns", &[], || {
        let user = u64::from(USER);
        let dirs = [
            c"/abi-fhns/on",
            c"/abi-fhns/on/dir",
            c"/abi-fhns/on/dir/deep",
            c"/abi-fhns/beside",
            c"/abi-fhns/under",
            c"/abi-fhns/under/dir",
        ];
        for path in dirs {
            mkdir(path)?;
            if call_chown(path.as_ptr() as u64, user, user) != Some(0) {
                return Err("chown failed");
            }
        }
        let theirs = c"/abi-fhns/on/theirs";
        mkdir(theirs)?;
        let file = c"/abi-fhns/on/file";
        close(open(file, O_CREAT | O_RDWR)?);
        let handle = |path: &CStr| Handle::of(0, path, 0).map(|(handle, _)| handle);
        let of = |path| handle(path).map_err(|_| "a handle");
        let (deep, beside) = (of(c"/abi-fhns/on/dir/deep")?, of(c"/abi-fhns/beside")?);
        let (theirs, file) = (of(theirs)?, of(file)?);
        let under = of(c"/abi-fhns/under/dir")?;
        // What is mounted here is locked in place in the namespace below.
        let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
        let cover = registry().mount(&auth, "/abi-fhns/under/dir", MemFs::new("abi-fhns-over"));
        let cover = cover.map_err(|_| "mounting the cover failed")?;
        let outcome = (|| {
            if call(Syscall::Setresgid.raw(), a2(user, user, user)) != Some(0) {
                return Err("setresgid failed");
            }
            drop_to_unprivileged_uid()?;
            let before = open(c"/abi-fhns/on", 0)?;
            expect(
                deep.open(before, O_DIRECTORY),
                EPERM,
                "without any privilege",
            )?;
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER | CLONE_NEWNS)) != Some(0) {
                return Err("unshare failed");
            }
            let namespace = crate::namespaces::current_user_ns(FAKE_TASK);
            let map = || {
                alloc::vec![IdMapEntry {
                    inner_start: 0,
                    outer_start: USER,
                    count: 1,
                }]
            };
            if namespace.write_uid_map(map()).is_err() || namespace.write_gid_map(map()).is_err() {
                return Err("writing the ID maps failed");
            }
            let on = open(c"/abi-fhns/on", 0)?;
            expect(deep.try_open(on, O_DIRECTORY), 0, "a directory below")?;
            expect(deep.open(on, 0), EPERM, "O_DIRECTORY is a must")?;
            expect(file.open(on, O_DIRECTORY), ESTALE, "a file")?;
            expect(beside.open(on, O_DIRECTORY), ESTALE, "not below")?;
            expect(
                theirs.open(on, O_DIRECTORY),
                ESTALE,
                "an owner that the namespace does not have",
            )?;
            let covered = open(c"/abi-fhns/under", 0)?;
            expect(
                under.open(covered, O_DIRECTORY),
                EPERM,
                "something is locked in place there",
            )
        })();
        let _ = registry().unmount(&cover, "/abi-fhns/under/dir");
        outcome
    })
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi", smoke_abi_file_handle_in_a_user_namespace);
