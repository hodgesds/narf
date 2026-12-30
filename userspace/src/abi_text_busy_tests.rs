// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: `ETXTBSY`, "text file busy".
//!
//! `inode->i_writecount` counts who has a file open for writing, and the other way
//! round who runs it (`get_write_access`, `deny_write_access`). A program that runs
//! cannot be written to, and a file that is open for writing cannot be run. Both go
//! by the inode, whatever name leads to it.

use alloc::string::String;
use alloc::sync::Arc;

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::AddressSpace;

use crate::abi_test_support::*;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_PATH: u64 = 0o10_000_000;
const O_TMPFILE: u64 = 0o20_000_000 | 0o200_000;

/// A child of the fixture process.
const CHILD: u64 = FAKE_TASK + 23;

/// Long enough to be read, and nothing that could run.
const NO_IMAGE: [u8; 128] = [b'x'; 128];

fn open(path: &str, flags: u64) -> Option<i64> {
    let path = alloc::format!("{path}\0");
    let args = a3(AT_FDCWD, path.as_ptr() as u64, flags, 0o755);
    call(Syscall::Openat.raw(), args)
}

fn open_fd(path: &str, flags: u64) -> Result<u64, &'static str> {
    open(path, flags)
        .and_then(|fd| u64::try_from(fd).ok())
        .ok_or("fixture: open failed")
}

/// What an open says, with the file closed again: 0 or an errno.
fn opens(path: &str, flags: u64) -> Option<i64> {
    let opened = open(path, flags)?;
    if let Ok(fd) = u64::try_from(opened) {
        close(fd);
        return Some(0);
    }
    Some(opened)
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

fn write(fd: u64, bytes: &[u8]) -> bool {
    let args = a2(fd, bytes.as_ptr() as u64, bytes.len() as u64);
    call(Syscall::Write.raw(), args) == Some(bytes.len() as i64)
}

fn make(path: &str, bytes: &[u8]) -> Result<(), &'static str> {
    let fd = open_fd(path, O_CREAT | O_WRONLY)?;
    let written = write(fd, bytes);
    close(fd);
    if written {
        Ok(())
    } else {
        Err("fixture: write failed")
    }
}

fn truncate(path: &str) -> Option<i64> {
    let path = alloc::format!("{path}\0");
    call(Syscall::Truncate.raw(), a1(path.as_ptr() as u64, 1))
}

fn exec(path: &str) -> Option<i64> {
    let path = alloc::format!("{path}\0");
    call(Syscall::Execve.raw(), a2(path.as_ptr() as u64, 0, 0))
}

/// `execveat(fd, "", AT_EMPTY_PATH)`.
fn exec_fd(fd: u64) -> Option<i64> {
    let empty = c"".as_ptr() as u64;
    call(Syscall::Execveat.raw(), a4(fd, empty, 0, 0, 0x1000))
}

fn size_of(path: &str) -> Option<u64> {
    let file = crate::handlers::resolve_file_absolute_ext(path, false)?;
    Some(file.stat().size)
}

/// `task` runs the program at `path`.
fn run(task: u64, path: &str) -> Result<(), &'static str> {
    let program =
        crate::handlers::resolve_file_absolute_ext(path, false).ok_or("fixture: no program")?;
    crate::handlers::set_proc_exe_with_file(task, path, Some(program));
    Ok(())
}

/// A tmpfs at `/tb` holding the program `p`, which cannot really run. Nothing runs
/// at the end.
fn with_fs(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_tmpfs("/tb", "size=1M", || {
        let outcome = make("/tb/p", &NO_IMAGE).and_then(|()| body());
        crate::handlers::__test_forget_program(FAKE_TASK);
        outcome
    })
}

/// `get_write_access`: nobody opens a program for writing while it runs, or
/// truncates it, by any name it has.
fn smoke_abi_text_busy_program_is_not_written() -> TestResult {
    with_fs(|| {
        let (old, new) = (c"/tb/p".as_ptr() as u64, c"/tb/q".as_ptr() as u64);
        let linked = call(Syscall::Linkat.raw(), a4(AT_FDCWD, old, AT_FDCWD, new, 0));
        if linked != Some(0) {
            return Err("fixture: link failed");
        }
        run(FAKE_TASK, "/tb/p")?;
        let fd = open_fd("/tb/p", O_RDONLY)?;
        let by_fd = alloc::format!("/proc/self/fd/{fd}");
        for name in ["/tb/p", "/tb/q", by_fd.as_str()] {
            let refused = [
                opens(name, O_WRONLY),
                opens(name, O_RDWR),
                opens(name, O_RDWR | O_TRUNC),
                opens(name, O_RDONLY | O_TRUNC),
                truncate(name),
            ];
            if refused != [Some(ETXTBSY); 5] {
                return Err("a program that runs was opened for writing");
            }
            if [opens(name, O_RDONLY), opens(name, O_PATH | O_RDWR)] != [Some(0); 2] {
                return Err("a program that runs could not be opened for reading");
            }
        }
        close(fd);
        if opens("/tb/q", O_WRONLY | O_CREAT) != Some(ETXTBSY) {
            return Err("a creating open wrote to a program that runs");
        }
        // The file is asked for before its mount, but after it for `O_TRUNC`.
        let _ = registry().set_flags_at("/tb", narf_filesystem::mnt_flags::READONLY);
        let read_only = [O_RDWR, O_RDWR | O_TRUNC].map(|flags| opens("/tb/q", flags));
        let _ = registry().set_flags_at("/tb", 0);
        if read_only != [Some(ETXTBSY), Some(EROFS)] {
            return Err("a program on a read-only mount was not refused as on Linux");
        }
        if size_of("/tb/p") != Some(NO_IMAGE.len() as u64) {
            return Err("a refused open cut the program off");
        }
        // A new file in its place is another inode.
        if call_unlink(old) != Some(0) || make("/tb/p", b"new").is_err() {
            return Err("a program that runs could not be replaced");
        }
        crate::handlers::__test_forget_program(FAKE_TASK);
        if [opens("/tb/q", O_RDWR), truncate("/tb/q")] != [Some(0); 2] {
            return Err("a program that ended could not be written to");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/text_busy",
    smoke_abi_text_busy_program_is_not_written
);

/// `dup_mm_exe_file`: a child runs the program as well, until it runs another one
/// or ends.
fn smoke_abi_text_busy_child_runs_the_program_too() -> TestResult {
    with_fs(|| {
        make("/tb/other", &NO_IMAGE)?;
        crate::handlers::register_task_to_pid(CHILD, CHILD);
        crate::handlers::register_pid_task_mapping(CHILD, CHILD);
        let _task = crate::task::Task::new_registered(CHILD, CHILD);
        let writable = || ["/tb/p", "/tb/other"].map(|path| opens(path, O_RDWR) == Some(0));
        let result = (|| {
            run(FAKE_TASK, "/tb/p")?;
            crate::proc_identity::inherit(FAKE_TASK, CHILD);
            let both = writable();
            run(FAKE_TASK, "/tb/other")?;
            let child = writable();
            run(CHILD, "/tb/other")?;
            let replaced = writable();
            crate::handlers::__test_forget_program(FAKE_TASK);
            let left = writable();
            crate::proc_identity::clear(CHILD);
            if [both, child] != [[false, true], [false, false]] {
                return Err("a program that a child runs was opened for writing");
            }
            if [replaced, left] != [[true, false]; 2] {
                return Err("the program of a task that runs another one is still busy");
            }
            if writable() != [true; 2] {
                return Err("the program of a task that exits is still busy");
            }
            Ok(())
        })();
        crate::proc_identity::clear(CHILD);
        crate::task::release_task(CHILD);
        crate::handlers::__test_forget_task_pid(CHILD);
        result
    })
}
kernel_test_in!(
    "syscall_abi/text_busy",
    smoke_abi_text_busy_child_runs_the_program_too
);

/// `deny_write_access`: a file that is open for writing does not run, until its last
/// descriptor is closed. Neither does a script whose interpreter is.
fn smoke_abi_text_busy_written_file_does_not_run() -> TestResult {
    with_fs(|| {
        make("/tb/script", b"#!/tb/p\n")?;
        let runs = || [exec("/tb/p"), exec("/tb/script")];
        if runs() != [Some(ENOEXEC); 2] {
            return Err("fixture: the program was not found");
        }
        for flags in [O_WRONLY, O_RDWR] {
            let fd = open_fd("/tb/p", flags)?;
            let by_fd = exec_fd(fd);
            let busy = runs();
            let copy = call(Syscall::Dup.raw(), a0(fd)).and_then(|fd| u64::try_from(fd).ok());
            close(fd);
            let still = runs();
            close(copy.ok_or("fixture: dup failed")?);
            if busy != [Some(ETXTBSY); 2] || by_fd != Some(ETXTBSY) {
                return Err("a file that is open for writing was executed");
            }
            if still != [Some(ETXTBSY); 2] {
                return Err("a file with a copy of the descriptor was executed");
            }
            if runs() != [Some(ENOEXEC); 2] {
                return Err("a file that was closed is still busy");
            }
        }
        let script = open_fd("/tb/script", O_WRONLY)?;
        let busy = runs();
        close(script);
        if busy != [Some(ENOEXEC), Some(ETXTBSY)] {
            return Err("a script that is open for writing was executed");
        }
        // None of these writes.
        for flags in [O_RDONLY, O_PATH | O_RDWR, 3] {
            let fd = open_fd("/tb/p", flags)?;
            let found = runs();
            close(fd);
            if found != [Some(ENOEXEC); 2] {
                return Err("a file that is open for reading was taken for a written one");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/text_busy",
    smoke_abi_text_busy_written_file_does_not_run
);

/// A file without a name is counted as well. The descriptor that `memfd_create`
/// makes does not write in this sense (`alloc_file_pseudo`), one that opens the
/// memfd again does.
fn smoke_abi_text_busy_files_without_a_name() -> TestResult {
    with_fs(|| {
        let unnamed = open_fd("/tb", O_TMPFILE | O_RDWR)?;
        let written = write(unnamed, &NO_IMAGE);
        let link = alloc::format!("/proc/self/fd/{unnamed}");
        let reader = open_fd(&link, O_RDONLY)?;
        let busy = exec_fd(reader);
        close(unnamed);
        let free = exec_fd(reader);
        close(reader);
        if !written || [busy, free] != [Some(ETXTBSY), Some(ENOEXEC)] {
            return Err("an unnamed file was not executed as it is open");
        }
        let name = c"image".as_ptr() as u64;
        let memfd = call(Syscall::MemfdCreate.raw(), a1(name, 0))
            .and_then(|fd| u64::try_from(fd).ok())
            .ok_or("fixture: memfd_create failed")?;
        let written = write(memfd, &NO_IMAGE);
        let made = exec_fd(memfd);
        let link = alloc::format!("/proc/self/fd/{memfd}");
        let writer = open_fd(&link, O_RDWR)?;
        let busy = exec_fd(memfd);
        close(writer);
        let free = exec_fd(memfd);
        close(memfd);
        if !written || [made, busy, free] != [Some(ENOEXEC), Some(ETXTBSY), Some(ENOEXEC)] {
            return Err("a memfd was not executed as it is open");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/text_busy",
    smoke_abi_text_busy_files_without_a_name
);

static MAPPED_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);

fn mapped_as() -> Option<Arc<AddressSpace>> {
    MAPPED_AS.lock().clone()
}

/// `vma->vm_file`: a mapping goes on using the descriptor's open file, so the file
/// is still open for writing once the descriptor is closed.
fn smoke_abi_text_busy_mapping_keeps_the_file_open() -> TestResult {
    const PROT_READ: u64 = 1;
    const MAP_SHARED: u64 = 1;
    with_fs(|| {
        // SAFETY: kernel tests run with paging enabled; the new root inherits
        // only the kernel half and is owned by this fixture.
        let aspace = unsafe { AddressSpace::new_for_user() }
            .map_err(|_| "fixture: no test address space")?;
        let aspace = Arc::new(aspace);
        crate::tests::set_parent_as(&MAPPED_AS, Some(Arc::clone(&aspace)));
        let before = crate::handlers::address_space_lookup();
        crate::handlers::install_address_space_lookup(mapped_as);
        let map = |fd: u64| {
            let args = SyscallArgs {
                arg0: 0,
                arg1: 4096,
                arg2: PROT_READ,
                arg3: MAP_SHARED,
                arg4: fd,
                arg5: 0,
            };
            let base = call(Syscall::Mmap.raw(), args)?;
            u64::try_from(base).ok()
        };
        let result = (|| {
            let mut found = [None; 4];
            for (at, flags) in [(0, O_RDWR), (2, O_RDONLY)] {
                let fd = open_fd("/tb/p", flags)?;
                let mapped = map(fd);
                close(fd);
                let mapped = mapped.ok_or("fixture: mmap failed")?;
                found[at] = open_to_run("/tb/p");
                let _ = call(Syscall::Munmap.raw(), a1(mapped, 4096));
                found[at + 1] = open_to_run("/tb/p");
            }
            // The last user of the address space goes, and not yet the last who
            // looks at it.
            let fd = open_fd("/tb/p", O_RDWR)?;
            let mapped = map(fd);
            close(fd);
            let busy = open_to_run("/tb/p");
            aspace.scheduler_attach_user_task();
            let reader = aspace.mmget_not_zero();
            let others = aspace.scheduler_detach_user_task();
            let read = open_to_run("/tb/p");
            drop(reader);
            let ended = open_to_run("/tb/p");
            if mapped.is_none()
                || others
                || [busy, read, ended] != [Some(ETXTBSY), Some(ETXTBSY), Some(0)]
            {
                return Err("a mapping of a process that ended keeps the file open");
            }
            if found != [Some(ETXTBSY), Some(0), Some(0), Some(0)] {
                return Err("a mapped file was not executed as it is open");
            }
            Ok(())
        })();
        crate::handlers::restore_address_space_lookup(before);
        crate::tests::set_parent_as(&MAPPED_AS, None);
        result
    })
}
kernel_test_in!(
    "syscall_abi/text_busy",
    smoke_abi_text_busy_mapping_keeps_the_file_open
);

/// Whether the file at `path` may run, without an exec: 0 or an errno.
fn open_to_run(path: &str) -> Option<i64> {
    let file = crate::handlers::resolve_file_absolute_ext(path, false)?;
    let active = crate::handlers::mount_active_at(FAKE_TASK, path);
    match crate::fd::deny_write_access(&file, active.as_deref()) {
        Ok(Some(_)) => Some(0),
        Ok(None) => None,
        Err(errno) => Some(-errno),
    }
}

/// `kernel_read_file`: a module that is open for writing is not loaded.
fn smoke_abi_text_busy_written_module_is_not_loaded() -> TestResult {
    with_fs(|| {
        let load = |fd: u64| call(Syscall::FinitModule.raw(), a2(fd, 0, 0));
        let reader = open_fd("/tb/p", O_RDONLY)?;
        let writer = open_fd("/tb/p", O_RDWR)?;
        let busy = [load(reader), load(writer)];
        close(writer);
        let free = load(reader);
        close(reader);
        if busy != [Some(ETXTBSY); 2] {
            return Err("a module that is open for writing was read");
        }
        if free == Some(ETXTBSY) {
            return Err("a module that is open for reading was not read");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/text_busy",
    smoke_abi_text_busy_written_module_is_not_loaded
);

/// Two filesystems have files with the same number.
fn smoke_abi_text_busy_goes_by_the_filesystem() -> TestResult {
    with_fs(|| {
        let mounted = narf_filesystem::registry()
            .mount(
                &narf_filesystem::bootstrap_mount_authority(),
                "/tb-other",
                MemFs::with_seeds("tb-other", &[("p", b"other")]),
            )
            .map_err(|_| "fixture: could not mount a second filesystem")?;
        let names = [String::from("/tb/p"), String::from("/tb-other/p")];
        let result = run(FAKE_TASK, "/tb/p").map(|()| names.map(|name| opens(&name, O_RDWR)));
        let _ = narf_filesystem::registry().unmount(&mounted, "/tb-other");
        if result? != [Some(ETXTBSY), Some(0)] {
            return Err("a program made a file of another filesystem busy");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/text_busy",
    smoke_abi_text_busy_goes_by_the_filesystem
);

/// `ovl_get_inode`: a program of a lower layer is still the one that runs when it was
/// copied up since, and is also not written to by another of its names.
fn smoke_abi_text_busy_overlay_copy_is_the_program() -> TestResult {
    with_fs(|| {
        use narf_filesystem::FsInstance;
        let lower = MemFs::with_seeds("tb-lower", &[("p", &NO_IMAGE)]).root();
        let upper = MemFs::new("tb-upper").root();
        let mounted = narf_filesystem::registry()
            .mount(
                &narf_filesystem::bootstrap_mount_authority(),
                "/tb-overlay",
                narf_filesystem::OverlayFs::new("overlay", upper, alloc::vec![lower]),
            )
            .map_err(|_| "fixture: could not mount an overlay")?;
        let (old, new) = (c"/tb-overlay/p", c"/tb-overlay/moved");
        let result = run(FAKE_TASK, "/tb-overlay/p").map(|()| {
            let (old, new) = (old.as_ptr() as u64, new.as_ptr() as u64);
            let changed = call_chmod(old, 0o700);
            let written = opens("/tb-overlay/p", O_RDWR);
            let moved = call_rename(old, new);
            let written = [written, opens("/tb-overlay/moved", O_RDWR)];
            crate::handlers::__test_forget_program(FAKE_TASK);
            (changed, moved, written, opens("/tb-overlay/moved", O_RDWR))
        });
        let _ = narf_filesystem::registry().unmount(&mounted, "/tb-overlay");
        let (changed, moved, written, ended) = result?;
        if [changed, moved] != [Some(0), Some(0)] {
            return Err("fixture: could not change the program");
        }
        if written != [Some(ETXTBSY), Some(ETXTBSY)] {
            return Err("a running program was opened for writing after its copy-up");
        }
        if ended != Some(0) {
            return Err("a program that ended is still busy");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/text_busy",
    smoke_abi_text_busy_overlay_copy_is_the_program
);
