// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — reading a directory while it changes.
//!
//! `rm -r`, `find -delete`, systemd's `rm_rf_children` and every `rmtree`
//! read a directory with `getdents64` and unlink each name a call returns
//! before making the next call. Linux keeps the directory position in
//! `f_pos` as the filesystem's own cookie for the next entry (`d_off`):
//! btrfs's `DIR_INDEX` key offset (`btrfs_real_readdir`), tmpfs's
//! `simple_offset` (`offset_readdir`), ext2's byte offset
//! (`ext2_readdir`), FAT's slot offset (`fat_readdir`). Unlinking a name
//! frees only that name's cookie, so the next call resumes exactly after the
//! last entry returned and nothing not yet returned is skipped. `telldir`
//! hands back such a cookie and `seekdir` (`lseek(SEEK_SET)`) resumes after
//! it, whatever was unlinked in between.
//!
//! The cases run each scenario on every filesystem the harness mounts from
//! a RAM image: tmpfs, btrfs, ext2 and FAT. MINIX is covered at the
//! `DirOps::readdir_async` level in its own crate.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use narf_block::ram::RamBlockDevice;
use narf_filesystem::FsInstance;

use crate::abi_test_support::*;
use narf_lib::tcb_arena::TcbArc;

const AT_FDCWD: u64 = (-100i64) as u64;
const O_WRONLY: u64 = 0o1;
const O_CREAT: u64 = 0o100;
const O_DIRECTORY: u64 = 0o200_000;
const AT_REMOVEDIR: u64 = 0x200;
const SEEK_SET: u64 = 0;

/// One `struct linux_dirent64`: `(d_ino, d_off, d_type, d_name)`.
type Dirent64 = (u64, u64, u8, String);

fn nul(s: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    bytes
}

fn openat(dirfd: u64, name: &str, flags: u64, mode: u64) -> Result<u64, &'static str> {
    let name = nul(name);
    match call(
        Syscall::Openat.raw(),
        a3(dirfd, name.as_ptr() as u64, flags, mode),
    ) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("openat failed"),
    }
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

fn unlinkat(dirfd: u64, name: &str, flags: u64) -> Option<i64> {
    let name = nul(name);
    call(
        Syscall::Unlinkat.raw(),
        a2(dirfd, name.as_ptr() as u64, flags),
    )
}

fn mkdirat(dirfd: u64, name: &str) -> Result<(), &'static str> {
    let name = nul(name);
    match call(
        Syscall::Mkdirat.raw(),
        a2(dirfd, name.as_ptr() as u64, 0o755),
    ) {
        Some(0) => Ok(()),
        _ => Err("mkdirat failed"),
    }
}

fn parse_dirents64(buf: &[u8]) -> Option<Vec<Dirent64>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let rec = buf.get(pos..)?;
        let reclen = u16::from_ne_bytes(rec.get(16..18)?.try_into().ok()?) as usize;
        if reclen < 20 || reclen > rec.len() {
            return None;
        }
        let ino = u64::from_ne_bytes(rec.get(..8)?.try_into().ok()?);
        let off = u64::from_ne_bytes(rec.get(8..16)?.try_into().ok()?);
        let name = &rec[19..reclen];
        let name = &name[..name.iter().position(|b| *b == 0)?];
        out.push((
            ino,
            off,
            rec[18],
            String::from(core::str::from_utf8(name).ok()?),
        ));
        pos += reclen;
    }
    Some(out)
}

/// One `getdents64` call into `buf`.
fn getdents64(fd: u64, buf: &mut [u8]) -> Result<Vec<Dirent64>, &'static str> {
    match call(
        Syscall::Getdents64.raw(),
        a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
    ) {
        Some(0) => Ok(Vec::new()),
        Some(n) if n > 0 => parse_dirents64(&buf[..n as usize]).ok_or("malformed linux_dirent64"),
        _ => Err("getdents64 failed"),
    }
}

/// Every record from the current position on, read `count` bytes at a time.
fn read_rest(fd: u64, count: usize) -> Result<Vec<Dirent64>, &'static str> {
    let mut all = Vec::new();
    let mut buf = vec![0u8; count];
    for _ in 0..8192 {
        let batch = getdents64(fd, &mut buf)?;
        if batch.is_empty() {
            return Ok(all);
        }
        all.extend(batch);
    }
    Err("getdents64 never reached the end of the directory")
}

fn is_dot(name: &str) -> bool {
    name == "." || name == ".."
}

/// Create `count` empty files in `dirfd`; returns their names, sorted.
fn populate(dirfd: u64, count: usize) -> Result<Vec<String>, &'static str> {
    let mut names = Vec::with_capacity(count);
    for i in 0..count {
        let name = alloc::format!("f{i:04}");
        let fd = openat(dirfd, &name, O_WRONLY | O_CREAT, 0o644)?;
        close(fd);
        names.push(name);
    }
    Ok(names)
}

/// Mount `fs` at `at`, run `body` in a fresh directory `at/d`, and remove
/// that directory afterwards (its removal is the assertion `rm -r` makes).
fn in_fresh_dir(
    at: &str,
    fs: TcbArc<dyn FsInstance>,
    body: impl FnOnce(u64) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    let handle = registry()
        .mount_arc(&bootstrap_mount_authority(), at, fs)
        .map_err(|_| "mounting the filesystem under test failed")?;
    let result = (|| {
        let root = openat(AT_FDCWD, at, O_DIRECTORY, 0)?;
        let result = (|| {
            mkdirat(root, "d")?;
            let dir = openat(root, "d", O_DIRECTORY, 0)?;
            let result = body(dir);
            close(dir);
            result
        })();
        close(root);
        result
    })();
    let _ = registry().unmount(&handle, at);
    result
}

fn tmpfs() -> Result<TcbArc<dyn FsInstance>, &'static str> {
    Ok(TcbArc::new(MemFs::new("readdir-tmpfs")))
}

fn btrfs() -> Result<TcbArc<dyn FsInstance>, &'static str> {
    let image = crate::abi_fault_write_tests::btrfs_decode_sparse(
        crate::abi_fault_write_tests::BTRFS_FST_FIXTURE_SPARSE,
    );
    let volume =
        crate::handlers::poll_io_to_completion(narf_drivers_fs_btrfs::volume::BtrfsVolume::mount(
            RamBlockDevice::from_image(512, image),
            narf_lib::id::DomainId::DRIVER_0,
        ))
        .and_then(Result::ok)
        .ok_or("mounting the btrfs fixture failed")?;
    Ok(volume as TcbArc<dyn FsInstance>)
}

/// The ext2 fixture has twenty free inodes: enough for the case directory
/// and sixteen files.
fn ext2() -> Result<TcbArc<dyn FsInstance>, &'static str> {
    let image = narf_drivers_fs_ext2::testing::hard_link_image(b"");
    let volume =
        crate::handlers::poll_io_to_completion(narf_drivers_fs_ext2::volume::Ext2Volume::mount(
            RamBlockDevice::from_image(512, image),
            narf_lib::id::DomainId::DRIVER_0,
        ))
        .and_then(Result::ok)
        .ok_or("mounting the ext2 fixture failed")?;
    Ok(volume as TcbArc<dyn FsInstance>)
}

/// An empty FAT12 volume of 1024 sectors: one reserved sector, two
/// three-sector FATs, a 512-entry root directory and 985 one-sector
/// clusters — room for a directory of a few hundred long names.
fn fat12_empty_image() -> Vec<u8> {
    const LBS: usize = 512;
    const TOTAL: u16 = 1024;
    const FAT_SECTORS: u16 = 3;
    let mut img = vec![0u8; LBS * usize::from(TOTAL)];
    img[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    img[3..11].copy_from_slice(b"NARFFAT ");
    img[11..13].copy_from_slice(&(LBS as u16).to_le_bytes());
    img[13] = 1; // sectors per cluster
    img[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved sectors
    img[16] = 2; // FATs
    img[17..19].copy_from_slice(&512u16.to_le_bytes()); // root entries
    img[19..21].copy_from_slice(&TOTAL.to_le_bytes());
    img[21] = 0xF8; // media
    img[22..24].copy_from_slice(&FAT_SECTORS.to_le_bytes());
    img[510] = 0x55;
    img[511] = 0xAA;
    for copy in 0..2 {
        let fat = LBS * (1 + copy * usize::from(FAT_SECTORS));
        // Entries 0 and 1: the media byte and end-of-chain.
        img[fat..fat + 3].copy_from_slice(&[0xF8, 0xFF, 0xFF]);
    }
    img
}

fn fat() -> Result<TcbArc<dyn FsInstance>, &'static str> {
    let volume =
        crate::handlers::poll_io_to_completion(narf_drivers_fs_fat::volume::FatVolume::mount(
            RamBlockDevice::from_image(512, fat12_empty_image()),
            narf_lib::id::DomainId::DRIVER_0,
        ))
        .and_then(Result::ok)
        .ok_or("mounting the FAT fixture failed")?;
    Ok(volume as TcbArc<dyn FsInstance>)
}

/// `rm -r`'s loop: read `dirfd` with `buf_len`-byte `getdents64` calls and
/// unlink every name a call returns before the next call. Every one of the
/// `count` files must be returned exactly once, and the directory must end
/// up empty.
fn unlink_while_reading(dirfd: u64, count: usize, buf_len: usize) -> Result<(), &'static str> {
    let created = populate(dirfd, count)?;
    drain_while_reading(dirfd, created, buf_len)
}

/// [`unlink_while_reading`]'s loop over a directory that holds exactly the
/// names `created`.
fn drain_while_reading(
    dirfd: u64,
    mut created: Vec<String>,
    buf_len: usize,
) -> Result<(), &'static str> {
    use core::fmt::Write as _;
    let count = created.len();
    let mut removed = Vec::with_capacity(count);
    let mut buf = vec![0u8; buf_len];
    let mut calls = 0usize;
    loop {
        let batch = getdents64(dirfd, &mut buf)?;
        if batch.is_empty() {
            break;
        }
        calls += 1;
        if calls > count + 8 {
            return Err("getdents64 kept returning entries");
        }
        for (_, _, _, name) in batch.into_iter().filter(|e| !is_dot(&e.3)) {
            if unlinkat(dirfd, &name, 0) != Some(0) {
                return Err("unlinking a name getdents64 just returned failed");
            }
            removed.push(name);
        }
    }
    if calls < 2 {
        return Err("the directory fit in one getdents64 call; the case needs more entries");
    }
    created.sort_unstable();
    removed.sort_unstable();
    if removed != created {
        let _ = writeln!(
            narf_console::Writer,
            "readdir-unlink: {} of {} names returned over {} calls",
            removed.len(),
            created.len(),
            calls,
        );
        return Err("getdents64 skipped or repeated names while the directory was emptied");
    }
    if call(Syscall::Lseek.raw(), a2(dirfd, 0, SEEK_SET)) != Some(0) {
        return Err("rewinding the emptied directory failed");
    }
    if read_rest(dirfd, 4096)?.iter().any(|e| !is_dot(&e.3)) {
        return Err("the directory still lists names after every one was unlinked");
    }
    Ok(())
}

/// `telldir` after an entry, unlink names on both sides of it, `seekdir`
/// back: the listing resumes with the entry after it and goes on with
/// exactly the names still linked that followed it.
fn seek_across_unlinks(dirfd: u64, count: usize) -> Result<(), &'static str> {
    populate(dirfd, count)?;
    let all = read_rest(dirfd, 4096)?;
    if all.len() != count + 2 || !all.iter().take(2).all(|e| is_dot(&e.3)) {
        return Err("the directory did not list `.`, `..` and its files");
    }
    // The entry whose d_off is the telldir value, half way down.
    let mark = 2 + count / 2;
    let mut gone = Vec::new();
    for (i, entry) in all.iter().enumerate().skip(2) {
        if i != mark + 1 && i % 2 == 0 {
            if unlinkat(dirfd, &entry.3, 0) != Some(0) {
                return Err("unlinking a listed name failed");
            }
            gone.push(entry.3.clone());
        }
    }
    let telldir = all[mark].1;
    if call(Syscall::Lseek.raw(), a2(dirfd, telldir, SEEK_SET)) != Some(telldir as i64) {
        return Err("lseek(dir, d_off, SEEK_SET) failed");
    }
    let resumed: Vec<String> = read_rest(dirfd, 4096)?.into_iter().map(|e| e.3).collect();
    let expected: Vec<String> = all[mark + 1..]
        .iter()
        .map(|e| e.3.clone())
        .filter(|name| !gone.contains(name))
        .collect();
    if resumed.first() != Some(&all[mark + 1].3) {
        return Err("seekdir to a telldir value did not resume at the entry after it");
    }
    if resumed != expected {
        return Err("seekdir after unlinks did not list exactly the remaining later names");
    }
    Ok(())
}

/// A writable overlay of two empty tmpfs layers.
fn overlay() -> Result<TcbArc<dyn FsInstance>, &'static str> {
    let upper = FsInstance::root(&MemFs::new("readdir-ovl-upper"));
    let lower = FsInstance::root(&MemFs::new("readdir-ovl-lower"));
    Ok(TcbArc::new(narf_filesystem::OverlayFs::new(
        "overlay",
        upper,
        vec![lower],
    )))
}

/// The fixture constructor of one filesystem under test.
type MakeFs = fn() -> Result<TcbArc<dyn FsInstance>, &'static str>;

/// [`unlink_while_reading`] in a fresh directory, then `rmdir` it — where
/// `rm -r` reports ENOTEMPTY when names were skipped.
fn rm_r(at: &str, make: MakeFs, count: usize, buf_len: usize) -> TestResult {
    with_setup(|| {
        let handle = registry()
            .mount_arc(&bootstrap_mount_authority(), at, make()?)
            .map_err(|_| "mounting the filesystem under test failed")?;
        let result = (|| {
            let root = openat(AT_FDCWD, at, O_DIRECTORY, 0)?;
            let result = (|| {
                mkdirat(root, "d")?;
                let dir = openat(root, "d", O_DIRECTORY, 0)?;
                let drained = unlink_while_reading(dir, count, buf_len);
                close(dir);
                drained?;
                if unlinkat(root, "d", AT_REMOVEDIR) != Some(0) {
                    return Err("rmdir of the emptied directory failed (ENOTEMPTY)");
                }
                Ok(())
            })();
            close(root);
            result
        })();
        let _ = registry().unmount(&handle, at);
        result
    })
}

fn smoke_abi_readdir_unlink_while_reading_tmpfs() -> TestResult {
    rm_r("/abi-rd-tmpfs", tmpfs, 300, 256)
}
kernel_test_in!(
    "syscall_abi/readdir-unlink",
    smoke_abi_readdir_unlink_while_reading_tmpfs
);

fn smoke_abi_readdir_unlink_while_reading_btrfs() -> TestResult {
    rm_r("/abi-rd-btrfs", btrfs, 300, 256)
}
kernel_test_in!(
    "syscall_abi/readdir-unlink",
    smoke_abi_readdir_unlink_while_reading_btrfs
);

fn smoke_abi_readdir_unlink_while_reading_ext2() -> TestResult {
    rm_r("/abi-rd-ext2", ext2, 16, 96)
}
kernel_test_in!(
    "syscall_abi/readdir-unlink",
    smoke_abi_readdir_unlink_while_reading_ext2
);

fn smoke_abi_readdir_unlink_while_reading_fat() -> TestResult {
    rm_r("/abi-rd-fat", fat, 300, 256)
}
kernel_test_in!(
    "syscall_abi/readdir-unlink",
    smoke_abi_readdir_unlink_while_reading_fat
);

fn seekdir_case(at: &str, make: MakeFs, count: usize) -> TestResult {
    with_setup(|| in_fresh_dir(at, make()?, |dir| seek_across_unlinks(dir, count)))
}

fn smoke_abi_readdir_seekdir_across_unlinks_tmpfs() -> TestResult {
    seekdir_case("/abi-rs-tmpfs", tmpfs, 40)
}
kernel_test_in!(
    "syscall_abi/readdir-seekdir",
    smoke_abi_readdir_seekdir_across_unlinks_tmpfs
);

fn smoke_abi_readdir_seekdir_across_unlinks_btrfs() -> TestResult {
    seekdir_case("/abi-rs-btrfs", btrfs, 40)
}
kernel_test_in!(
    "syscall_abi/readdir-seekdir",
    smoke_abi_readdir_seekdir_across_unlinks_btrfs
);

fn smoke_abi_readdir_seekdir_across_unlinks_ext2() -> TestResult {
    seekdir_case("/abi-rs-ext2", ext2, 16)
}
kernel_test_in!(
    "syscall_abi/readdir-seekdir",
    smoke_abi_readdir_seekdir_across_unlinks_ext2
);

fn smoke_abi_readdir_seekdir_across_unlinks_fat() -> TestResult {
    seekdir_case("/abi-rs-fat", fat, 40)
}
kernel_test_in!(
    "syscall_abi/readdir-seekdir",
    smoke_abi_readdir_seekdir_across_unlinks_fat
);

/// `btrfs_set_inode_index`: a directory's next `DIR_INDEX` only grows while
/// the filesystem is mounted. Removing the newest name and creating two
/// more gives them indices past the removed one, not the removed one's: the
/// position after `f0001` (its `d_off`, index + 1) is where `f0002` was, and
/// the first new name lands one past it.
fn smoke_abi_readdir_btrfs_index_not_reused() -> TestResult {
    with_setup(|| {
        in_fresh_dir("/abi-rd-btrfs-index", btrfs()?, |dir| {
            populate(dir, 3)?;
            if unlinkat(dir, "f0002", 0) != Some(0) {
                return Err("unlinking the newest name failed");
            }
            for name in ["n0", "n1"] {
                close(openat(dir, name, O_WRONLY | O_CREAT, 0o644)?);
            }
            let listed = read_rest(dir, 4096)?;
            let d_off = |name: &str| listed.iter().find(|e| e.3 == name).map(|e| e.1);
            let (Some(before), Some(first)) = (d_off("f0001"), d_off("n0")) else {
                return Err("the directory did not list f0001 and n0");
            };
            if first != before + 2 {
                return Err("a new name was given the DIR_INDEX of a removed one");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/readdir-btrfs-index",
    smoke_abi_readdir_btrfs_index_not_reused
);

/// `ovl_iterate`: an open merged directory serves positions from the
/// listing it took at its first read, so `rm -r` over an overlay directory
/// sees every name once.
fn smoke_abi_readdir_unlink_while_reading_overlay() -> TestResult {
    rm_r("/abi-rd-ovl", overlay, 300, 256)
}
kernel_test_in!(
    "syscall_abi/readdir-unlink",
    smoke_abi_readdir_unlink_while_reading_overlay
);

/// The same over a merged directory: half the names in the lower layer
/// (each unlink leaves a whiteout in the upper), half created through the
/// overlay into the upper.
fn smoke_abi_readdir_unlink_while_reading_overlay_merged() -> TestResult {
    const AT: &str = "/abi-rd-ovl-merged";
    with_setup(|| {
        let lower = FsInstance::root(&MemFs::new("readdir-ovl-merged-lower"));
        let lower_d = crate::handlers::poll_io_to_completion(lower.mkdir("d"))
            .and_then(Result::ok)
            .ok_or("mkdir in the lower layer failed")?;
        let mut names = Vec::new();
        for i in 0..150 {
            let name = alloc::format!("l{i:04}");
            crate::handlers::poll_io_to_completion(lower_d.create(&name))
                .and_then(Result::ok)
                .ok_or("creating a lower-layer file failed")?;
            names.push(name);
        }
        let upper = FsInstance::root(&MemFs::new("readdir-ovl-merged-upper"));
        let fs: TcbArc<dyn FsInstance> = TcbArc::new(narf_filesystem::OverlayFs::new(
            "overlay",
            upper,
            vec![lower],
        ));
        let handle = registry()
            .mount_arc(&bootstrap_mount_authority(), AT, fs)
            .map_err(|_| "mounting the overlay failed")?;
        let result = (|| {
            let dir = openat(AT_FDCWD, "/abi-rd-ovl-merged/d", O_DIRECTORY, 0)?;
            let result = populate(dir, 150).and_then(|created| {
                names.extend(created);
                drain_while_reading(dir, core::mem::take(&mut names), 256)
            });
            close(dir);
            result
        })();
        let _ = registry().unmount(&handle, AT);
        result
    })
}
kernel_test_in!(
    "syscall_abi/readdir-unlink",
    smoke_abi_readdir_unlink_while_reading_overlay_merged
);

/// `proc_readfd_common`: `/proc/self/fd` positions are fd numbers, so a
/// process closing each descriptor a read listed (`closefrom` walking the
/// directory) hides none of the others.
fn smoke_abi_readdir_proc_fd_survives_close() -> TestResult {
    use core::fmt::Write as _;
    with_setup(|| {
        // The hooks are installed after the tests have run.
        let _before = narf_filesystem::procfs::__TestTaskHooks::save();
        narf_filesystem::procfs::set_fd_list_hook(crate::handlers::proc_fd_list);
        let mut opened = Vec::new();
        for _ in 0..40 {
            match openat(AT_FDCWD, "/", O_DIRECTORY, 0) {
                Ok(fd) => opened.push(fd),
                Err(why) => {
                    opened.into_iter().for_each(close);
                    return Err(why);
                }
            }
        }
        let result = (|| {
            let dir = openat(AT_FDCWD, "/proc/self/fd", O_DIRECTORY, 0)?;
            let mut closed = Vec::new();
            let mut buf = vec![0u8; 128];
            let mut drained = Ok(());
            for _ in 0..200 {
                let batch = match getdents64(dir, &mut buf) {
                    Ok(batch) => batch,
                    Err(why) => {
                        drained = Err(why);
                        break;
                    }
                };
                if batch.is_empty() {
                    break;
                }
                for (_, _, _, name) in batch {
                    let Ok(fd) = name.parse::<u64>() else {
                        continue;
                    };
                    if opened.contains(&fd) && !closed.contains(&fd) {
                        close(fd);
                        closed.push(fd);
                    }
                }
            }
            close(dir);
            drained?;
            if closed.len() != opened.len() {
                let _ = writeln!(
                    narf_console::Writer,
                    "readdir-proc-fd: {} of {} descriptors listed",
                    closed.len(),
                    opened.len(),
                );
                opened.retain(|fd| !closed.contains(fd));
                return Err(
                    "a read of /proc/self/fd skipped a descriptor after listed ones closed",
                );
            }
            opened.clear();
            Ok(())
        })();
        opened.into_iter().for_each(close);
        result
    })
}
kernel_test_in!(
    "syscall_abi/readdir-proc",
    smoke_abi_readdir_proc_fd_survives_close
);
