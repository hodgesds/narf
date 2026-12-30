// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — what an inotify watch is on, when it ends, and
//! which events each call raises, in which order (inotify(7),
//! `include/linux/fsnotify.h`).

use alloc::boxed::Box;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::ffi::CStr;
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::{DirEntry, DirOps, FileOps};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::AddressSpace;

use crate::abi_fsnotify_ns_tests::{at, create, mount, told, touch, watch_for};
use crate::abi_test_support::*;

const O_WRONLY: u64 = 0o1;
const O_RDWR: u64 = 0o2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_DIRECTORY: u64 = 0o200_000;
const O_PATH: u64 = 0o10_000_000;
const IN_NONBLOCK: u64 = 0o4000;

const IN_ACCESS: u32 = 0x1;
const IN_MODIFY: u32 = 0x2;
const IN_ATTRIB: u32 = 0x4;
const IN_CLOSE_WRITE: u32 = 0x8;
const IN_CLOSE_NOWRITE: u32 = 0x10;
const IN_OPEN: u32 = 0x20;
const IN_MOVED_FROM: u32 = 0x40;
const IN_MOVED_TO: u32 = 0x80;
const IN_CREATE: u32 = 0x100;
const IN_DELETE: u32 = 0x200;
const IN_DELETE_SELF: u32 = 0x400;
const IN_MOVE_SELF: u32 = 0x800;
const IN_ALL_EVENTS: u32 = 0xfff;
const IN_UNMOUNT: u32 = 0x2000;
const IN_IGNORED: u32 = 0x8000;
const IN_ONLYDIR: u32 = 0x0100_0000;
const IN_DONT_FOLLOW: u32 = 0x0200_0000;
const IN_EXCL_UNLINK: u32 = 0x0400_0000;
const IN_MASK_CREATE: u32 = 0x1000_0000;
const IN_MASK_ADD: u32 = 0x2000_0000;
const IN_ISDIR: u32 = 0x4000_0000;

const MOUNT: &str = "/abi-inotify";
const DIR: &CStr = c"/abi-inotify";
const FILE: &CStr = c"/abi-inotify/f";
const LINK: &CStr = c"/abi-inotify/l";
const NEW: &CStr = c"/abi-inotify/n";

type Outcome = Result<(), &'static str>;

/// Run `body` with a tmpfs that has the file `f` with eight bytes.
fn with_file(body: impl FnOnce() -> Outcome) -> TestResult {
    with_tmpfs(MOUNT, "size=1M", || {
        create(FILE)?;
        let file = open(FILE, O_WRONLY)?;
        if write(file, 8) != Some(8) {
            return Err("fixture: write failed");
        }
        close(file);
        body()
    })
}

fn open(path: &CStr, flags: u64) -> Result<u64, &'static str> {
    match call_open(at(path), flags) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("open failed"),
    }
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

fn write(fd: u64, len: usize) -> Option<i64> {
    let data = [b'x'; 8];
    call(
        Syscall::Write.raw(),
        a2(fd, data.as_ptr() as u64, len as u64),
    )
}

fn done(result: Option<i64>, what: &'static str) -> Outcome {
    match result {
        Some(0..) => Ok(()),
        _ => Err(what),
    }
}

/// Whether `events` are these masks and names, in this order.
fn are(events: &[(u32, String)], want: &[(u32, &str)]) -> bool {
    let events = events.iter().map(|(mask, name)| (*mask, name.as_str()));
    events.eq(want.iter().copied())
}

/// A watch is on the inode: it is told of what is done by every name, also after a
/// rename and by a file that was opened before.
fn smoke_abi_inotify_watch_is_on_the_inode() -> TestResult {
    with_file(|| {
        done(call_link(at(FILE), at(LINK)), "link failed")?;
        let watched = watch_for(FILE, IN_MODIFY)?;
        let before = open(FILE, O_WRONLY)?;
        let modified = |name: &CStr| -> Result<bool, &'static str> {
            let file = open(name, O_WRONLY)?;
            let written = write(file, 1);
            close(file);
            Ok(written == Some(1) && are(&told(watched), &[(IN_MODIFY, "")]))
        };
        if !modified(LINK)? {
            return Err("a watch was not told of a write by another name of its file");
        }
        done(call_rename(at(FILE), at(NEW)), "rename failed")?;
        if !modified(NEW)? || !modified(LINK)? {
            return Err("a watch lost its file with a rename");
        }
        if write(before, 1) != Some(1) || !are(&told(watched), &[(IN_MODIFY, "")]) {
            return Err("a file that was opened before the rename told nobody");
        }
        // Another file with the old name is another inode.
        create(FILE)?;
        if modified(FILE)? || !told(watched).is_empty() {
            return Err("a watch took a new file for the one that had its name");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/inotify",
    smoke_abi_inotify_watch_is_on_the_inode
);

/// `fsnotify_inoderemove`: the inode goes with the last use of it, after the last
/// name and the last close.
fn smoke_abi_inotify_delete_self_waits_for_the_last_close() -> TestResult {
    with_file(|| {
        let mask = IN_ATTRIB | IN_CLOSE_NOWRITE | IN_DELETE_SELF;
        let watched = watch_for(FILE, mask)?;
        let (first, second) = (open(FILE, 0)?, open(FILE, 0)?);
        done(call_unlink(at(FILE)), "unlink failed")?;
        if !are(&told(watched), &[(IN_ATTRIB, "")]) {
            return Err("an unlink of an open file is a change of its link count alone");
        }
        close(first);
        if !are(&told(watched), &[(IN_CLOSE_NOWRITE, "")]) {
            return Err("the first close of a removed file ended its watch");
        }
        close(second);
        let last = [
            (IN_CLOSE_NOWRITE, ""),
            (IN_DELETE_SELF, ""),
            (IN_IGNORED, ""),
        ];
        if !are(&told(watched), &last) {
            return Err("the last close of a removed file did not end its watch");
        }

        // With another name it stays.
        create(FILE)?;
        done(call_link(at(FILE), at(LINK)), "link failed")?;
        let watched = watch_for(FILE, mask)?;
        done(call_unlink(at(FILE)), "unlink failed")?;
        if !are(&told(watched), &[(IN_ATTRIB, "")]) {
            return Err("a file with another name was taken for a removed one");
        }
        done(call_unlink(at(LINK)), "unlink failed")?;
        let last = [(IN_ATTRIB, ""), (IN_DELETE_SELF, ""), (IN_IGNORED, "")];
        if !are(&told(watched), &last) {
            return Err("a watch did not end with the last name of its file");
        }

        // What a rename replaces is removed.
        create(FILE)?;
        create(NEW)?;
        let replaced = watch_for(FILE, mask | IN_MOVE_SELF)?;
        let moved = watch_for(NEW, mask | IN_MOVE_SELF)?;
        done(call_rename(at(NEW), at(FILE)), "rename failed")?;
        if !are(&told(replaced), &last) {
            return Err("a watch did not end with a file that a rename replaced");
        }
        if !are(&told(moved), &[(IN_MOVE_SELF, "")]) {
            return Err("what was moved is not told of its move alone");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/inotify",
    smoke_abi_inotify_delete_self_waits_for_the_last_close
);

static MAPPED_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);

fn mapped_as() -> Option<Arc<AddressSpace>> {
    MAPPED_AS.lock().clone()
}

/// `vma->vm_file`: a file is open for as long as some part of it is mapped, and one
/// without a name stays until then.
fn smoke_abi_inotify_mapping_keeps_the_file_open() -> TestResult {
    const PROT_READ: u64 = 1;
    const MAP_SHARED: u64 = 1;
    const PAGE: u64 = 4096;
    let body = || {
        let watched = watch_for(FILE, IN_ATTRIB | IN_CLOSE_NOWRITE | IN_DELETE_SELF)?;
        let file = open(FILE, 0)?;
        let args = SyscallArgs {
            arg0: 0,
            arg1: 2 * PAGE,
            arg2: PROT_READ,
            arg3: MAP_SHARED,
            arg4: file,
            arg5: 0,
        };
        let mapped = call(Syscall::Mmap.raw(), args);
        close(file);
        let mapped = mapped.and_then(|base| u64::try_from(base).ok());
        let mapped = mapped.ok_or("fixture: mmap failed")?;
        done(call_unlink(at(FILE)), "unlink failed")?;
        if !are(&told(watched), &[(IN_ATTRIB, "")]) {
            return Err("a file that is mapped was closed with its descriptor");
        }
        let unmap = |from: u64| done(call(Syscall::Munmap.raw(), a1(from, PAGE)), "munmap failed");
        unmap(mapped)?;
        if !told(watched).is_empty() {
            return Err("a file was closed with a part of its mapping");
        }
        unmap(mapped + PAGE)?;
        let last = [
            (IN_CLOSE_NOWRITE, ""),
            (IN_DELETE_SELF, ""),
            (IN_IGNORED, ""),
        ];
        if !are(&told(watched), &last) {
            return Err("a file was not closed with its last mapping");
        }
        Ok(())
    };
    with_file(|| {
        // SAFETY: kernel tests run with paging enabled; the new root inherits only the
        // kernel half and is owned by this fixture.
        let aspace = unsafe { AddressSpace::new_for_user() }
            .map_err(|_| "fixture: no test address space")?;
        drop(MAPPED_AS.replace(Some(Arc::new(aspace))));
        let before = crate::handlers::address_space_lookup();
        crate::handlers::install_address_space_lookup(mapped_as);
        let outcome = body();
        crate::handlers::restore_address_space_lookup(before);
        let aspace = MAPPED_AS.lock().take();
        drop(aspace);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/inotify",
    smoke_abi_inotify_mapping_keeps_the_file_open
);

/// A device node is an inode of the filesystem that it is on, whatever device an open
/// of it leads to.
fn smoke_abi_inotify_device_node() -> TestResult {
    const S_IFCHR: u64 = 0o020_000;
    const NULL: u64 = 0x0103;
    with_file(|| {
        let node = a3(AT_FDCWD, at(NEW), S_IFCHR | 0o666, NULL);
        done(call(Syscall::Mknodat.raw(), node), "mknodat failed")?;
        let watched = watch_for(NEW, IN_OPEN | IN_CLOSE_WRITE)?;
        touch(NEW, O_WRONLY)?;
        if !are(&told(watched), &[(IN_OPEN, ""), (IN_CLOSE_WRITE, "")]) {
            return Err("the watch of a device node was not told of its use");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/inotify", smoke_abi_inotify_device_node);

/// A directory of a filesystem that has no inode numbers.
struct Unnumbered {
    _kept: u64,
}

impl DirOps for Unnumbered {
    fn lookup(&self, _name: &str) -> Option<TcbArc<dyn FileOps>> {
        None
    }

    fn iter<'a>(&'a self) -> Box<dyn Iterator<Item = DirEntry> + 'a> {
        Box::new(core::iter::empty())
    }
}

/// The handle of an inode that its filesystem gives no number: a number that is the
/// inode's alone and says no more.
fn smoke_abi_inotify_handle_without_an_inode_number() -> TestResult {
    use crate::file_handle::FileHandle;
    use crate::fsnotify::object::{directory_key, Inode};
    let handle = |dir: &Unnumbered| {
        let key = directory_key(dir);
        FileHandle::of(&Inode { superblock: 1, key })
    };
    let dirs = [Unnumbered { _kept: 1 }, Unnumbered { _kept: 2 }];
    let first = handle(&dirs[0]);
    if first == handle(&dirs[1]) || first != handle(&dirs[0]) {
        return TestResult::Fail("two inodes have one handle, or one has two");
    }
    let place = (&dirs[0] as *const Unnumbered as u64).to_ne_bytes();
    if first.bytes().windows(8).any(|word| word == place) {
        return TestResult::Fail("a handle is not a number of its own");
    }
    TestResult::Pass
}
kernel_test_in!(
    "syscall_abi/inotify",
    smoke_abi_inotify_handle_without_an_inode_number
);

/// `FAN_MARK_EVICTABLE`: such a mark keeps no inode, also not one that is known by the
/// object which is kept for it. It ends with that, and until it does nothing else gets
/// the place of the object.
fn smoke_abi_fanotify_evictable_mark_without_an_inode_number() -> TestResult {
    use crate::fsnotify::hooks::Target;
    use crate::fsnotify::object::directory_key;
    let dir: TcbArc<dyn DirOps> = TcbArc::new(Unnumbered { _kept: 1 });
    let mut target = Target::new(
        crate::handlers::directory_file(TcbArc::clone(&dir)),
        None,
        None,
    );
    // As on a mount.
    target.inode.superblock = 1;
    let lifetime = target.evictable_lifetime();
    if target.inode.is_numbered() || target.inode.key != directory_key(&*dir) {
        return TestResult::Fail("a directory without a number is not known by its object");
    }
    let key = target.inode.key;
    drop(target);
    if lifetime.is_over() {
        return TestResult::Fail("a mark ended before its inode");
    }
    drop(dir);
    if !lifetime.is_over() {
        return TestResult::Fail("an evictable mark keeps its inode");
    }
    let next = TcbArc::new(Unnumbered { _kept: 2 });
    if directory_key(&*next) == key {
        return TestResult::Fail("another inode was taken for the one that a mark was on");
    }
    TestResult::Pass
}
kernel_test_in!(
    "syscall_abi/fanotify",
    smoke_abi_fanotify_evictable_mark_without_an_inode_number
);

/// `fsnotify_sb_delete`: every watch on a filesystem ends with its last mount.
fn smoke_abi_inotify_unmount_ends_the_watches() -> TestResult {
    const INNER: &CStr = c"/abi-inotify/m";
    const OTHER: &CStr = c"/abi-inotify/o";
    const MS_BIND: u64 = 1 << 12;
    with_file(|| {
        for dir in [INNER, OTHER] {
            done(call_mkdir(at(dir), 0o755), "mkdir failed")?;
        }
        mount(c"none", INNER, c"tmpfs", 0)?;
        create(c"/abi-inotify/m/f")?;
        mount(INNER, OTHER, c"none", MS_BIND)?;
        let (dir, file) = (
            watch_for(INNER, IN_OPEN)?,
            watch_for(c"/abi-inotify/m/f", IN_OPEN)?,
        );
        let outside = watch_for(FILE, IN_OPEN)?;
        let unmount = |path: &CStr| call(Syscall::Umount2.raw(), a1(at(path), 0));
        done(unmount(INNER), "umount failed")?;
        if !told(dir).is_empty() || !told(file).is_empty() {
            return Err("a watch ended with one of two mounts");
        }
        done(unmount(OTHER), "umount failed")?;
        // `IN_ISDIR` comes with it for a directory.
        let of_dir = [(IN_UNMOUNT | IN_ISDIR, ""), (IN_IGNORED, "")];
        let of_file = [(IN_UNMOUNT, ""), (IN_IGNORED, "")];
        if !are(&told(dir), &of_dir) || !are(&told(file), &of_file) {
            return Err("want IN_UNMOUNT and IN_IGNORED for each watch");
        }
        if !told(outside).is_empty() {
            return Err("a watch on another filesystem was told of an unmount");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/inotify",
    smoke_abi_inotify_unmount_ends_the_watches
);

/// A file is gone with its last name, also where `stat` does not go by the number of
/// names that the filesystem says: an overlay's file of a lower layer.
fn smoke_abi_inotify_another_name_on_an_overlay() -> TestResult {
    const LOWER_FILE: &CStr = c"/abi-inotify/lower/f";
    const MERGED: &CStr = c"/abi-inotify/m";
    const TWO_NAMES: &CStr = c"/abi-inotify/m/f";
    const ONE_NAME: &CStr = c"/abi-inotify/m/g";
    let layers =
        c"lowerdir=/abi-inotify/lower,upperdir=/abi-inotify/upper,workdir=/abi-inotify/work";
    with_file(|| {
        for dir in [
            c"/abi-inotify/lower",
            c"/abi-inotify/upper",
            c"/abi-inotify/work",
            MERGED,
        ] {
            done(call_mkdir(at(dir), 0o755), "mkdir failed")?;
        }
        create(LOWER_FILE)?;
        let linked = call_link(at(LOWER_FILE), at(c"/abi-inotify/lower/l"));
        done(linked, "link failed")?;
        create(c"/abi-inotify/lower/g")?;
        let overlay = a4(at(c"overlay"), at(MERGED), at(c"overlay"), 0, at(layers));
        done(call(Syscall::Mount.raw(), overlay), "mount failed")?;
        let of_two = watch_for(TWO_NAMES, IN_DELETE_SELF)?;
        let of_one = watch_for(ONE_NAME, IN_DELETE_SELF)?;
        done(call_unlink(at(TWO_NAMES)), "unlink failed")?;
        done(call_unlink(at(ONE_NAME)), "unlink failed")?;
        if !told(of_two).is_empty() {
            return Err("a watch ended while its file had another name");
        }
        if !are(&told(of_one), &[(IN_DELETE_SELF, ""), (IN_IGNORED, "")]) {
            return Err("a watch did not end with the last name of its file");
        }
        done(
            call(Syscall::Umount2.raw(), a1(at(MERGED), 0)),
            "umount failed",
        )
    })
}
kernel_test_in!(
    "syscall_abi/inotify",
    smoke_abi_inotify_another_name_on_an_overlay
);

/// `IN_EXCL_UNLINK`: nothing about a file that has lost its name.
fn smoke_abi_inotify_excl_unlink() -> TestResult {
    with_file(|| {
        let excluding = watch_for(DIR, IN_MODIFY | IN_EXCL_UNLINK)?;
        let including = watch_for(DIR, IN_MODIFY)?;
        let file = open(FILE, O_WRONLY)?;
        let named = [(IN_MODIFY, "f")];
        if write(file, 1) != Some(1)
            || !are(&told(excluding), &named)
            || !are(&told(including), &named)
        {
            return Err("a directory was not told of a write to its file");
        }
        done(call_unlink(at(FILE)), "unlink failed")?;
        if write(file, 1) != Some(1) || !are(&told(including), &named) {
            return Err("a directory was not told of a write to a removed file");
        }
        if !told(excluding).is_empty() {
            return Err("IN_EXCL_UNLINK told of a removed file");
        }
        close(file);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/inotify", smoke_abi_inotify_excl_unlink);

fn add_watch(instance: u64, path: &CStr, mask: u32) -> Option<i64> {
    let args = a2(instance, at(path), u64::from(mask));
    call(Syscall::InotifyAddWatch.raw(), args)
}

fn new_instance() -> Result<u64, &'static str> {
    match call(Syscall::InotifyInit1.raw(), a0(IN_NONBLOCK)) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("inotify_init1 failed"),
    }
}

/// The flags of inotify_add_watch(2): what a second watch on an inode does to the
/// first, by whichever name, and how the path is looked up.
fn smoke_abi_inotify_add_watch_flags() -> TestResult {
    with_file(|| {
        done(call_link(at(FILE), at(LINK)), "link failed")?;
        done(call_symlink(at(FILE), at(NEW)), "symlink failed")?;
        let instance = new_instance()?;
        let first = add_watch(instance, FILE, IN_OPEN);
        done(first, "inotify_add_watch failed")?;
        if add_watch(instance, LINK, IN_CLOSE_NOWRITE | IN_MASK_ADD) != first {
            return Err("another name of a watched inode got a watch of its own");
        }
        touch(FILE, 0)?;
        if !are(&told(instance), &[(IN_OPEN, ""), (IN_CLOSE_NOWRITE, "")]) {
            return Err("IN_MASK_ADD did not add to the mask");
        }
        if add_watch(instance, NEW, IN_CLOSE_NOWRITE) != first {
            return Err("a link was not followed to the watched inode");
        }
        touch(FILE, 0)?;
        if !are(&told(instance), &[(IN_CLOSE_NOWRITE, "")]) {
            return Err("a second watch did not replace the mask of the first");
        }
        if add_watch(instance, LINK, IN_OPEN | IN_MASK_CREATE) != Some(EEXIST) {
            return Err("IN_MASK_CREATE for a watched inode: want -EEXIST");
        }
        let of_link = add_watch(instance, NEW, IN_ATTRIB | IN_DONT_FOLLOW | IN_MASK_CREATE);
        if of_link.is_none_or(|wd| wd < 1) || of_link == first {
            return Err("IN_DONT_FOLLOW did not watch the link itself");
        }
        if add_watch(instance, FILE, IN_OPEN | IN_ONLYDIR) != Some(ENOTDIR) {
            return Err("IN_ONLYDIR for a file: want -ENOTDIR");
        }
        let both = IN_OPEN | IN_MASK_ADD | IN_MASK_CREATE;
        if add_watch(instance, FILE, both) != Some(EINVAL)
            || add_watch(999, FILE, both) != Some(EBADF)
        {
            return Err("IN_MASK_ADD with IN_MASK_CREATE: want -EINVAL, after -EBADF");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/inotify", smoke_abi_inotify_add_watch_flags);

/// `inotify_merge`: an event that says what the last one that waits says is not
/// queued again, and one that does not is, whatever waits before that.
fn smoke_abi_inotify_merges_with_the_last_event() -> TestResult {
    with_file(|| {
        let watched = watch_for(FILE, IN_MODIFY | IN_ATTRIB)?;
        let file = open(FILE, O_WRONLY)?;
        for _ in 0..3 {
            done(write(file, 1), "write failed")?;
        }
        done(call_chmod(at(FILE), 0o600), "chmod failed")?;
        done(write(file, 1), "write failed")?;
        close(file);
        let want = [(IN_MODIFY, ""), (IN_ATTRIB, ""), (IN_MODIFY, "")];
        if !are(&told(watched), &want) {
            return Err("three writes, a change and a write are three events");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/inotify",
    smoke_abi_inotify_merges_with_the_last_event
);

/// What a directory is told of the calls that open, make, remove and rename what is
/// in it.
fn smoke_abi_inotify_directory_events_in_order() -> TestResult {
    const SUB: &CStr = c"/abi-inotify/d";
    with_file(|| {
        let watched = watch_for(DIR, IN_ALL_EVENTS)?;
        let expect = |want: &[(u32, &str)], what: &'static str| -> Outcome {
            if are(&told(watched), want) {
                Ok(())
            } else {
                Err(what)
            }
        };
        create(NEW)?;
        let made = [(IN_CREATE, "n"), (IN_OPEN, "n"), (IN_CLOSE_WRITE, "n")];
        expect(&made, "open(O_CREAT) of a new file: create, open, close")?;
        create(NEW)?;
        expect(
            &made[1..],
            "open(O_CREAT) of a file that is there creates none",
        )?;
        touch(FILE, O_WRONLY | O_TRUNC)?;
        let truncated = [(IN_OPEN, "f"), (IN_MODIFY, "f"), (IN_CLOSE_WRITE, "f")];
        expect(&truncated, "open(O_TRUNC): open, modify, close")?;
        touch(FILE, O_PATH)?;
        expect(&[], "an O_PATH open tells of nothing")?;
        done(call_chmod(at(FILE), 0o600), "chmod failed")?;
        expect(&[(IN_ATTRIB, "f")], "chmod(2) changes an attribute")?;
        done(call_link(at(FILE), at(LINK)), "link failed")?;
        expect(&[(IN_CREATE, "l")], "link(2) creates a name")?;
        done(call_rename(at(LINK), at(NEW)), "rename failed")?;
        let moved = [(IN_MOVED_FROM, "l"), (IN_MOVED_TO, "n")];
        expect(&moved, "rename(2) is told of as two halves and no more")?;
        // Two names of one inode: nothing is done.
        done(call_rename(at(NEW), at(FILE)), "rename failed")?;
        expect(
            &[],
            "a rename of a name to another of the same file is none",
        )?;
        done(call_unlink(at(NEW)), "unlink failed")?;
        expect(&[(IN_DELETE, "n")], "unlink(2) deletes a name")?;
        done(call_symlink(at(FILE), at(NEW)), "symlink failed")?;
        expect(&[(IN_CREATE, "n")], "symlink(2) creates a name")?;
        done(call_mkdir(at(SUB), 0o755), "mkdir failed")?;
        expect(
            &[(IN_CREATE | IN_ISDIR, "d")],
            "mkdir(2) creates a directory",
        )?;
        let dir = open(SUB, O_DIRECTORY)?;
        let mut entries = [0u8; 512];
        let args = a2(dir, entries.as_mut_ptr() as u64, entries.len() as u64);
        done(call(Syscall::Getdents64.raw(), args), "getdents64 failed")?;
        close(dir);
        let listed = [
            (IN_OPEN | IN_ISDIR, "d"),
            (IN_ACCESS | IN_ISDIR, "d"),
            (IN_CLOSE_NOWRITE | IN_ISDIR, "d"),
        ];
        expect(&listed, "a directory that is listed: open, access, close")?;
        done(call_rmdir(at(SUB)), "rmdir failed")?;
        expect(
            &[(IN_DELETE | IN_ISDIR, "d")],
            "rmdir(2) deletes a directory",
        )?;
        let fifo = a3(AT_FDCWD, at(SUB), 0o010_600, 0);
        done(call(Syscall::Mknodat.raw(), fifo), "mknodat failed")?;
        expect(&[(IN_CREATE, "d")], "mknod(2) creates a name")
    })
}
kernel_test_in!(
    "syscall_abi/inotify",
    smoke_abi_inotify_directory_events_in_order
);

/// What a file is told of each call that reads, writes or changes it.
fn smoke_abi_inotify_file_events_of_each_call() -> TestResult {
    const UTIME_OMIT: u64 = 0x3fff_fffe;
    with_file(|| {
        let file = open(FILE, O_RDWR)?;
        let mut pipe = [0i32; 2];
        let made = call(Syscall::Pipe2.raw(), a1(pipe.as_mut_ptr() as u64, 0));
        done(made, "pipe2 failed")?;
        let sink = open(NEW, O_CREAT | O_WRONLY)?;
        let watched = watch_for(FILE, IN_ALL_EVENTS)?;
        let mut buf = [b'x'; 8];
        let buf = buf.as_mut_ptr() as u64;
        let iov = [buf, 1u64];
        let iov = iov.as_ptr() as u64;
        // atime 1000 s and mtime 2000 s; one of the two; neither.
        let (both, atime, mtime, none) = (
            [1000u64, 0, 2000, 0],
            [1000u64, 0, 0, UTIME_OMIT],
            [0u64, UTIME_OMIT, 2000, 0],
            [0u64, UTIME_OMIT, 0, UTIME_OMIT],
        );
        let utimes = |times: &[u64; 4]| a3(AT_FDCWD, at(FILE), times.as_ptr() as u64, 0);
        let (name, unchanged) = (at(c"user.k"), u64::from(u32::MAX));
        let calls = [
            (Syscall::Read, a2(file, buf, 1), IN_ACCESS, "read"),
            (Syscall::Readv, a2(file, iov, 1), IN_ACCESS, "readv"),
            (Syscall::Pread64, a3(file, buf, 1, 0), IN_ACCESS, "pread64"),
            (Syscall::Preadv, a4(file, iov, 1, 0, 0), IN_ACCESS, "preadv"),
            (
                Syscall::Pread64,
                a3(file, buf, 1, 4096),
                0,
                "pread64 at the end of the file",
            ),
            (
                Syscall::Splice,
                a5(file, 0, pipe[1] as u64, 0, 1, 0),
                IN_ACCESS,
                "splice from the file",
            ),
            (
                Syscall::Sendfile,
                a3(sink, file, 0, 1),
                IN_ACCESS,
                "sendfile",
            ),
            (Syscall::Write, a2(file, buf, 1), IN_MODIFY, "write"),
            (Syscall::Writev, a2(file, iov, 1), IN_MODIFY, "writev"),
            (
                Syscall::Pwrite64,
                a3(file, buf, 1, 0),
                IN_MODIFY,
                "pwrite64",
            ),
            (
                Syscall::Pwritev,
                a4(file, iov, 1, 0, 0),
                IN_MODIFY,
                "pwritev",
            ),
            (Syscall::Write, a2(file, buf, 0), 0, "write of nothing"),
            (
                Syscall::Splice,
                a5(pipe[0] as u64, 0, file, 0, 1, 0),
                IN_MODIFY,
                "splice to the file",
            ),
            (Syscall::Ftruncate, a1(file, 64), IN_MODIFY, "ftruncate"),
            (Syscall::Truncate, a1(at(FILE), 32), IN_MODIFY, "truncate"),
            (
                Syscall::Fallocate,
                a3(file, 0, 0, 64),
                IN_MODIFY,
                "fallocate",
            ),
            (Syscall::Fchmod, a1(file, 0o644), IN_ATTRIB, "fchmod"),
            (Syscall::Fchown, a2(file, 0, 0), IN_ATTRIB, "fchown"),
            (
                Syscall::Fchown,
                a2(file, unchanged, unchanged),
                0,
                "fchown of neither owner",
            ),
            (Syscall::Utimensat, utimes(&both), IN_ATTRIB, "utimensat"),
            (
                Syscall::Utimensat,
                utimes(&atime),
                IN_ACCESS,
                "utimensat of the access time",
            ),
            (
                Syscall::Utimensat,
                utimes(&mtime),
                IN_MODIFY,
                "utimensat of the modification time",
            ),
            (Syscall::Utimensat, utimes(&none), 0, "utimensat of neither"),
            (
                Syscall::Setxattr,
                a4(at(FILE), name, name, 1, 0),
                IN_ATTRIB,
                "setxattr",
            ),
            (
                Syscall::Fremovexattr,
                a1(file, name),
                IN_ATTRIB,
                "fremovexattr",
            ),
        ];
        for (syscall, args, event, what) in calls {
            if call(syscall.raw(), args).is_none_or(|result| result < 0) {
                return Err(what);
            }
            let events = told(watched);
            let is_right = if event == 0 {
                events.is_empty()
            } else {
                are(&events, &[(event, "")])
            };
            if !is_right {
                return Err(what);
            }
        }
        close(file);
        if !are(&told(watched), &[(IN_CLOSE_WRITE, "")]) {
            return Err("close");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/inotify",
    smoke_abi_inotify_file_events_of_each_call
);

/// A pipe and a socket, which only the link to a descriptor leads to, are watched
/// for what goes through them.
fn smoke_abi_inotify_pipes_and_sockets() -> TestResult {
    use narf_filesystem::procfs::{__test_fd_path_hook_restore, __test_fd_path_hook_snapshot};
    let body = || {
        let watch = |fd: u64| {
            let link = alloc::format!("/proc/self/fd/{fd}\0");
            let link = CStr::from_bytes_with_nul(link.as_bytes()).map_err(|_| "no link")?;
            watch_for(link, IN_ALL_EVENTS)
        };
        let pair = |made: Option<i64>, fds: [i32; 2]| match made {
            Some(0) => Ok(fds.map(|fd| fd as u64)),
            _ => Err("fixture: no pair of descriptors"),
        };
        let mut buf = [0u8; 8];
        let mut fds = [0i32; 2];
        let made = call(Syscall::Pipe2.raw(), a1(fds.as_mut_ptr() as u64, 0));
        let [reader, writer] = pair(made, fds)?;
        const AF_UNIX: u64 = 1;
        const SOCK_STREAM: u64 = 1;
        let made = call(
            Syscall::SocketPair.raw(),
            a3(AF_UNIX, SOCK_STREAM, 0, fds.as_mut_ptr() as u64),
        );
        let [receiver, sender] = pair(made, fds)?;
        let read = |fd: u64, buf: &mut [u8; 8]| {
            call(Syscall::Read.raw(), a2(fd, buf.as_mut_ptr() as u64, 8))
        };

        let pipe = watch(reader)?;
        if write(writer, 2) != Some(2) || read(reader, &mut buf) != Some(2) {
            return Err("the pipe does not work");
        }
        close(writer);
        // Both ends are one inode.
        let want = [(IN_MODIFY, ""), (IN_ACCESS, ""), (IN_CLOSE_WRITE, "")];
        if !are(&told(pipe), &want) {
            return Err("the watch of a pipe was not told of its use");
        }

        let (receiving, sending) = (watch(receiver)?, watch(sender)?);
        if write(sender, 2) != Some(2) || read(receiver, &mut buf) != Some(2) {
            return Err("the sockets do not work");
        }
        if !are(&told(sending), &[(IN_MODIFY, "")]) || !are(&told(receiving), &[(IN_ACCESS, "")]) {
            return Err("the watch of a socket was not told of its use");
        }
        close(sender);
        // `sock_alloc_file` opens a socket for reading and writing.
        if !are(&told(sending), &[(IN_CLOSE_WRITE, "")]) {
            return Err("the watch of a socket was not told of its close");
        }
        Ok(())
    };
    with_setup(|| {
        let previous = __test_fd_path_hook_snapshot();
        __test_fd_path_hook_restore(crate::handlers::fd_path_of as usize);
        let outcome = body();
        __test_fd_path_hook_restore(previous);
        outcome
    })
}
kernel_test_in!("syscall_abi/inotify", smoke_abi_inotify_pipes_and_sockets);

/// `inotify_show_fdinfo`: one line for each watch, with the handle that
/// name_to_handle_at(2) gives for its inode.
fn smoke_abi_inotify_fdinfo() -> TestResult {
    with_file(|| {
        let instance = watch_for(FILE, IN_OPEN | IN_EXCL_UNLINK)?;
        let mut handle = [0u8; 8 + 128];
        handle[..4].copy_from_slice(&128u32.to_ne_bytes());
        let mut mount_id = 0i32;
        let args = a4(
            AT_FDCWD,
            at(FILE),
            handle.as_mut_ptr() as u64,
            (&mut mount_id as *mut i32) as u64,
            0,
        );
        done(
            call(Syscall::NameToHandleAt.raw(), args),
            "name_to_handle_at failed",
        )?;
        let word = |at: usize| u32::from_ne_bytes([0, 1, 2, 3].map(|byte| handle[at + byte]));
        let (len, kind) = (word(0), word(4));
        let mut want = alloc::format!("fhandle-bytes:{len:x} fhandle-type:{kind:x} f_handle:");
        for byte in &handle[8..8 + len as usize] {
            want.push_str(&alloc::format!("{byte:02x}"));
        }
        let mut info = String::new();
        let file = fd::lookup(FAKE_TASK, instance as u32).ok_or("no instance")?;
        file.ops.show_fdinfo(&mut info);
        let lines: Vec<&str> = info.lines().collect();
        let [line] = lines[..] else {
            return Err("one watch is one line of fdinfo");
        };
        if !line.starts_with("inotify wd:1 ino:")
            || !line.contains(" mask:4000020 ignored_mask:0 ")
            || !line.ends_with(&want)
        {
            return Err("fdinfo does not describe the watch");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/inotify", smoke_abi_inotify_fdinfo);
