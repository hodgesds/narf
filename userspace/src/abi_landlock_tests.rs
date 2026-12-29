// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance: Landlock.
//!
//! The answers are those of Linux 7.1, as `tools/testing/selftests/landlock/`
//! checks them.

use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;

use crate::abi_test_support::*;
use crate::abi_tid_lookup_tests::{
    with_groups, GROUP_PID, LEADER_TASK, OTHER_PID, OTHER_TASK, SIB_TASK, SIB_TID,
};
use crate::landlock::{access_fs as fs, access_net as net, domain_of, scope};

type Outcome = Result<(), &'static str>;

const RULE_PATH_BENEATH: u64 = 1;
const RULE_NET_PORT: u64 = 2;
const TSYNC: u64 = 1 << 3;

const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;
const O_RDWR: u64 = 2;
const O_CREAT: u64 = 0o100;
const O_TRUNC: u64 = 0o1000;
const O_PATH: u64 = 0o1000_0000;
const O_TMPFILE: u64 = 0o2020_0000;

const AF_UNIX: u64 = 1;
const AF_INET: u64 = 2;
const SOCK_STREAM: u64 = 1;
const SOCK_DGRAM: u64 = 2;

const SIGUSR1: u64 = 10;

fn sys(number: Syscall, args: SyscallArgs) -> i64 {
    call(number.raw(), args).unwrap_or(i64::MIN)
}

fn c(path: &str) -> String {
    format!("{path}\0")
}

fn open_with(path: &str, flags: u64) -> i64 {
    let path = c(path);
    sys(
        Syscall::Openat,
        a3(AT_FDCWD, path.as_ptr() as u64, flags, 0o600),
    )
}

/// What an open says, with the file closed again: 0 or an errno.
fn open(path: &str, flags: u64) -> i64 {
    let fd = open_with(path, flags);
    if fd < 0 {
        return fd;
    }
    close(fd);
    0
}

fn close(fd: i64) {
    let _ = sys(Syscall::Close, a0(fd as u64));
}

fn mkdir(path: &str) -> i64 {
    let path = c(path);
    sys(Syscall::Mkdirat, a2(AT_FDCWD, path.as_ptr() as u64, 0o755))
}

fn unlink(path: &str, flags: u64) -> i64 {
    let path = c(path);
    sys(Syscall::Unlinkat, a2(AT_FDCWD, path.as_ptr() as u64, flags))
}

fn symlink(target: &str, link: &str) -> i64 {
    let (target, link) = (c(target), c(link));
    sys(
        Syscall::Symlinkat,
        a2(target.as_ptr() as u64, AT_FDCWD, link.as_ptr() as u64),
    )
}

fn rename_with(old: &str, new: &str, flags: u64) -> i64 {
    let (old, new) = (c(old), c(new));
    sys(
        Syscall::Renameat2,
        a4(
            AT_FDCWD,
            old.as_ptr() as u64,
            AT_FDCWD,
            new.as_ptr() as u64,
            flags,
        ),
    )
}

fn rename(old: &str, new: &str) -> i64 {
    rename_with(old, new, 0)
}

fn link(old: &str, new: &str) -> i64 {
    let (old, new) = (c(old), c(new));
    sys(
        Syscall::Linkat,
        a4(
            AT_FDCWD,
            old.as_ptr() as u64,
            AT_FDCWD,
            new.as_ptr() as u64,
            0,
        ),
    )
}

fn create_ruleset(attr: &[u64]) -> i64 {
    let size = core::mem::size_of_val(attr) as u64;
    sys(
        Syscall::LandlockCreateRuleset,
        a2(attr.as_ptr() as u64, size, 0),
    )
}

/// A ruleset that handles these rights.
fn ruleset(fs: u32, net: u32, scope: u32) -> Result<i64, &'static str> {
    let fd = create_ruleset(&[u64::from(fs), u64::from(net), u64::from(scope)]);
    if fd < 0 {
        return Err("landlock_create_ruleset refused a good ruleset");
    }
    Ok(fd)
}

/// `struct landlock_path_beneath_attr`.
fn path_attr(rights: u64, fd: i64) -> [u8; 12] {
    let mut attr = [0; 12];
    attr[..8].copy_from_slice(&rights.to_ne_bytes());
    attr[8..].copy_from_slice(&(fd as i32).to_ne_bytes());
    attr
}

fn add_path_rule(ruleset: i64, rights: u64, fd: i64) -> i64 {
    let attr = path_attr(rights, fd);
    sys(
        Syscall::LandlockAddRule,
        a3(ruleset as u64, RULE_PATH_BENEATH, attr.as_ptr() as u64, 0),
    )
}

fn add_port_rule(ruleset: i64, rights: u64, port: u64) -> i64 {
    let attr = [rights, port];
    sys(
        Syscall::LandlockAddRule,
        a3(ruleset as u64, RULE_NET_PORT, attr.as_ptr() as u64, 0),
    )
}

/// Allow `rights` beneath `path`.
fn allow(ruleset: i64, path: &str, rights: u32) -> Outcome {
    let fd = open_with(path, O_PATH);
    if fd < 0 {
        return Err("could not open the path of a rule");
    }
    let added = add_path_rule(ruleset, u64::from(rights), fd);
    close(fd);
    if added != 0 {
        return Err("landlock_add_rule refused a good rule");
    }
    Ok(())
}

fn restrict_with(ruleset: i64, flags: u64) -> i64 {
    sys(Syscall::LandlockRestrictSelf, a1(ruleset as u64, flags))
}

/// Restrict the calling task to `ruleset`.
fn restrict(ruleset: i64) -> Outcome {
    let result = restrict_with(ruleset, 0);
    close(ruleset);
    if result != 0 {
        return Err("landlock_restrict_self failed");
    }
    Ok(())
}

/// Give `task` a credential of its own again, with no domain.
fn release(task: u64) {
    drop(crate::cred::set_landlock(task, None));
}

fn expect(got: i64, want: i64, message: &'static str) -> Outcome {
    if got == want {
        return Ok(());
    }
    use core::fmt::Write as _;
    let _ = writeln!(
        narf_console::Writer,
        "landlock: got {got}, want {want}: {message}"
    );
    Err(message)
}

/// `/ll` with two directories, `/ll/a` and `/ll/b`, and a file `f` in each and
/// at the top.
fn with_tree(body: impl FnOnce() -> Outcome) -> TestResult {
    with_memfs("/ll", "landlock", &[("f", b"top"), ("prog", b"")], || {
        for dir in ["/ll/a", "/ll/b"] {
            expect(mkdir(dir), 0, "the fixture's mkdir failed")?;
            let file = format!("{dir}/f");
            expect(open(&file, O_CREAT | O_RDWR), 0, "the fixture has no file")?;
        }
        body()
    })
}

fn smoke_abi_landlock_create_ruleset_errnos() -> TestResult {
    with_setup(|| {
        let raw = |attr: u64, size: u64, flags: u64| {
            sys(Syscall::LandlockCreateRuleset, a2(attr, size, flags))
        };
        let attr = [u64::from(fs::READ_FILE), 0, 0, 0];
        let ptr = attr.as_ptr() as u64;
        expect(raw(0, 0, 1), 9, "the ABI version is not Linux 7.1's")?;
        expect(raw(0, 0, 2), 7, "the errata are not Linux 7.1's")?;
        for (attr, size, flags, want) in [
            (ptr, 0, 1, EINVAL),
            (0, 24, 1, EINVAL),
            (0, 0, 3, EINVAL),
            (0, 0, 4, EINVAL),
            (0, 0, 0, EFAULT),
            (0, 24, 0, EFAULT),
            (ptr, 0, 0, EINVAL),
            (ptr, 7, 0, EINVAL),
            (ptr, 4097, 0, E2BIG),
        ] {
            expect(raw(attr, size, flags), want, "a bad attr has another errno")?;
        }
        // One that knows less than this kernel, and one that knows more.
        for size in [8, 16, 24, 32] {
            let fd = raw(ptr, size, 0);
            if fd < 0 {
                return Err("an attr of another size was refused");
            }
            const F_GETFD: u64 = 1;
            let flags = sys(Syscall::Fcntl, a1(fd as u64, F_GETFD));
            expect(flags, 1, "a ruleset is not close-on-exec")?;
            close(fd);
        }
        expect(
            create_ruleset(&[1, 0, 0, 1]),
            E2BIG,
            "a field that is not known was ignored",
        )?;
        expect(create_ruleset(&[0, 0, 0]), ENOMSG, "an empty ruleset")?;
        for bad in [
            [u64::from(fs::ALL) + 1, 0, 0],
            [1 << 63, 0, 0],
            [0, u64::from(net::ALL) + 1, 0],
            [0, 0, u64::from(scope::ALL) + 1],
        ] {
            expect(create_ruleset(&bad), EINVAL, "a right that is not known")?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/landlock",
    smoke_abi_landlock_create_ruleset_errnos
);

fn smoke_abi_landlock_add_rule_errnos() -> TestResult {
    with_tree(|| {
        let handled = fs::READ_FILE | fs::READ_DIR;
        let rules = ruleset(handled, net::BIND_TCP, 0)?;
        let (dir, file) = (open_with("/ll/a", O_PATH), open_with("/ll/a/f", O_RDONLY));
        let read_file = u64::from(fs::READ_FILE);
        let raw = |fd: i64, kind: u64, attr: u64, flags: u64| {
            sys(Syscall::LandlockAddRule, a3(fd as u64, kind, attr, flags))
        };
        let good = path_attr(read_file, dir);
        let good = good.as_ptr() as u64;
        expect(raw(rules, 1, good, 1), EINVAL, "add_rule flags")?;
        expect(raw(rules, 0, good, 0), EINVAL, "rule type 0")?;
        expect(raw(rules, 3, good, 0), EINVAL, "rule type 3")?;
        expect(raw(-1, 1, good, 0), EBADF, "no ruleset")?;
        expect(raw(dir, 1, good, 0), EBADFD, "a directory as ruleset")?;
        expect(raw(rules, 1, 0, 0), EFAULT, "no attr")?;
        expect(add_path_rule(rules, 0, dir), ENOMSG, "a rule for nothing")?;
        expect(
            add_path_rule(rules, u64::from(fs::EXECUTE), dir),
            EINVAL,
            "a right that the ruleset does not handle",
        )?;
        expect(add_path_rule(rules, read_file, -1), EBADF, "no parent")?;
        expect(
            add_path_rule(rules, read_file, rules),
            EBADFD,
            "a ruleset as parent",
        )?;
        expect(
            add_path_rule(rules, u64::from(fs::READ_DIR), file),
            EINVAL,
            "a directory's right on a file",
        )?;
        expect(add_path_rule(rules, read_file, file), 0, "a rule on a file")?;
        expect(add_path_rule(rules, read_file, dir), 0, "a rule on a dir")?;

        let bind = u64::from(net::BIND_TCP);
        expect(add_port_rule(rules, 0, 80), ENOMSG, "a port for nothing")?;
        expect(
            add_port_rule(rules, u64::from(net::CONNECT_TCP), 80),
            EINVAL,
            "a net right that the ruleset does not handle",
        )?;
        expect(add_port_rule(rules, bind, 65536), EINVAL, "port 65536")?;
        expect(add_port_rule(rules, bind, 65535), 0, "port 65535")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_add_rule_errnos);

fn smoke_abi_landlock_restrict_self_errnos() -> TestResult {
    with_setup(|| {
        let rules = ruleset(fs::READ_FILE, 0, 0)?;
        let logs_only = 1 << 2;
        expect(restrict_with(-1, 0), EBADF, "no ruleset")?;
        expect(restrict_with(rules, 1 << 4), EINVAL, "an unknown flag")?;
        expect(restrict_with(-1, logs_only), 0, "no ruleset, for the log")?;
        if domain_of(FAKE_TASK).is_some() {
            return Err("a flag about the log made a domain");
        }
        let std = open_with("/", O_PATH);
        expect(restrict_with(std, 0), EBADFD, "a directory as ruleset")?;
        close(std);

        // Without CAP_SYS_ADMIN it takes no_new_privs.
        drop_to_unprivileged_uid()?;
        expect(restrict_with(rules, 0), EPERM, "it needs a privilege")?;
        const PR_SET_NO_NEW_PRIVS: u64 = 38;
        let set = sys(Syscall::Prctl, a4(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0));
        expect(set, 0, "PR_SET_NO_NEW_PRIVS failed")?;
        // `LANDLOCK_MAX_NUM_LAYERS`.
        for _ in 0..16 {
            expect(restrict_with(rules, 0), 0, "one of 16 layers was refused")?;
        }
        expect(restrict_with(rules, 0), E2BIG, "a 17th layer")
    })
}
kernel_test_in!(
    "syscall_abi/landlock",
    smoke_abi_landlock_restrict_self_errnos
);

/// Rules apply to everything beneath them, to opens for the rights that the
/// ruleset handles, and to nothing else.
fn smoke_abi_landlock_open() -> TestResult {
    with_tree(|| {
        let before = open_with("/ll/b/f", O_RDWR);
        let rules = ruleset(fs::READ_FILE | fs::WRITE_FILE | fs::READ_DIR, 0, 0)?;
        allow(rules, "/ll/a", fs::READ_FILE | fs::READ_DIR)?;
        allow(rules, "/ll/f", fs::WRITE_FILE)?;
        restrict(rules)?;

        for (path, flags, want) in [
            ("/ll/a/f", O_RDONLY, 0),
            ("/ll/a/f", O_WRONLY, EACCES),
            ("/ll/a/f", O_RDWR, EACCES),
            ("/ll/a", O_RDONLY, 0),
            ("/ll/f", O_WRONLY, 0),
            ("/ll/f", O_RDONLY, EACCES),
            ("/ll/b/f", O_RDONLY, EACCES),
            ("/ll/b", O_RDONLY, EACCES),
            ("/ll", O_RDONLY, EACCES),
            ("/ll/a/../b/f", O_RDONLY, EACCES),
            ("/ll/b/../a/f", O_RDONLY, 0),
            // `O_PATH` opens nothing.
            ("/ll/b/f", O_PATH, 0),
            ("/ll/b/none", O_RDONLY, ENOENT),
        ] {
            expect(open(path, flags), want, path)?;
        }
        // A symbolic link has the rights of what it leads to. Making one is not
        // handled here.
        expect(symlink("/ll/b/f", "/ll/a/out"), 0, "symlink")?;
        expect(open("/ll/a/out", O_RDONLY), EACCES, "a link out of a rule")?;
        expect(symlink("/ll/a/f", "/ll/b/in"), 0, "symlink")?;
        expect(open("/ll/b/in", O_RDONLY), 0, "a link into a rule")?;
        // A file that is open stays usable.
        let mut byte = [0u8; 1];
        let read = sys(
            Syscall::Read,
            a2(before as u64, byte.as_mut_ptr() as u64, 1),
        );
        if read < 0 {
            return Err("a file that was open before can no longer be read");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_open);

/// A new layer takes rights away and gives none back, whatever its rules say.
fn smoke_abi_landlock_layers() -> TestResult {
    with_tree(|| {
        let handled = fs::READ_FILE | fs::WRITE_FILE;
        let first = ruleset(handled, 0, 0)?;
        allow(first, "/ll/a", handled)?;
        restrict(first)?;
        let second = ruleset(handled, 0, 0)?;
        allow(second, "/ll", fs::READ_FILE)?;
        restrict(second)?;
        expect(open("/ll/a/f", O_RDONLY), 0, "both layers allow this")?;
        expect(open("/ll/a/f", O_WRONLY), EACCES, "the second does not")?;
        expect(open("/ll/b/f", O_RDONLY), EACCES, "the first does not")?;
        // One that handles something else leaves the rest as it was.
        restrict(ruleset(fs::MAKE_DIR, 0, 0)?)?;
        expect(open("/ll/a/f", O_RDONLY), 0, "nothing handles this again")?;
        expect(mkdir("/ll/a/d"), EACCES, "the third layer")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_layers);

/// A child has its parent's domain, and what it adds does not reach the parent.
fn smoke_abi_landlock_fork_inherits() -> TestResult {
    const CHILD: u64 = FAKE_TASK + 7;
    with_tree(|| {
        restrict(ruleset(fs::READ_FILE, 0, 0)?)?;
        let parent = domain_of(FAKE_TASK);
        crate::handlers::cred_fork(FAKE_TASK, CHILD);
        let child = domain_of(CHILD);
        let same = match (&parent, &child) {
            (Some(parent), Some(child)) => Arc::ptr_eq(parent, child),
            _ => false,
        };
        let related = [(CHILD, FAKE_TASK), (FAKE_TASK, CHILD)]
            .iter()
            .all(|&(tracer, tracee)| crate::landlock::may_trace(tracer, tracee));
        release(CHILD);
        crate::cred::forget_unbound(CHILD);
        if !same {
            return Err("a child does not have its parent's domain");
        }
        if !related {
            return Err("two tasks of one domain may not trace each other");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_fork_inherits);

/// Making and removing names takes a right to the directory, by the type of the
/// file, and a refusal leaves nothing behind.
fn smoke_abi_landlock_make_and_remove() -> TestResult {
    with_tree(|| {
        let make = fs::MAKE_REG | fs::MAKE_DIR | fs::MAKE_SYM | fs::MAKE_FIFO | fs::MAKE_SOCK;
        let handled = make | fs::REMOVE_FILE | fs::REMOVE_DIR | fs::WRITE_FILE;
        let rules = ruleset(handled, 0, 0)?;
        allow(
            rules,
            "/ll/a",
            fs::MAKE_REG | fs::REMOVE_FILE | fs::MAKE_FIFO,
        )?;
        allow(rules, "/ll/b", fs::MAKE_DIR | fs::REMOVE_DIR | fs::MAKE_SYM)?;
        restrict(rules)?;

        // Being allowed to make a file is not being allowed to write to it.
        expect(open("/ll/a/new", O_CREAT | O_RDONLY), 0, "creat in a")?;
        expect(open("/ll/a/new2", O_CREAT | O_WRONLY), EACCES, "creat w")?;
        expect(open("/ll/b/new", O_CREAT | O_RDONLY), EACCES, "creat in b")?;
        expect(
            open("/ll/b/new", O_PATH),
            ENOENT,
            "a refused creat made one",
        )?;
        expect(mkdir("/ll/a/d"), EACCES, "mkdir in a")?;
        expect(mkdir("/ll/b/d"), 0, "mkdir in b")?;
        expect(symlink("f", "/ll/a/s"), EACCES, "symlink in a")?;
        expect(symlink("f", "/ll/b/s"), 0, "symlink in b")?;
        const S_IFIFO: u64 = 0o010000;
        for (path, want) in [("/ll/a/p", 0), ("/ll/b/p", EACCES)] {
            let name = c(path);
            let args = a3(AT_FDCWD, name.as_ptr() as u64, S_IFIFO | 0o600, 0);
            expect(sys(Syscall::Mknodat, args), want, path)?;
        }
        expect(unlink("/ll/a/new", 0), 0, "unlink in a")?;
        expect(unlink("/ll/b/s", 0), EACCES, "unlink in b")?;
        expect(unlink("/ll/b/d", AT_REMOVEDIR), 0, "rmdir in b")?;
        expect(unlink("/ll/b", AT_REMOVEDIR), EACCES, "rmdir of b")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_make_and_remove);

/// "Whiteout objects are guarded with MAKE_REG": one that `mknod` makes, and one
/// that a rename leaves in the old directory.
fn smoke_abi_landlock_whiteout() -> TestResult {
    const RENAME_WHITEOUT: u64 = 4;
    const S_IFCHR: u64 = 0o020000;
    with_tree(|| {
        let handled = fs::MAKE_REG | fs::MAKE_CHAR | fs::MAKE_DIR | fs::REMOVE_DIR;
        for path in ["/ll/a/d", "/ll/b/d"] {
            expect(mkdir(path), 0, "mkdir")?;
        }
        let rules = ruleset(handled, 0, 0)?;
        allow(rules, "/ll/a", handled & !fs::MAKE_CHAR)?;
        // Everything but the one right.
        allow(rules, "/ll/b", handled & !fs::MAKE_REG)?;
        restrict(rules)?;

        for (path, want) in [("/ll/a/w", 0), ("/ll/b/w", EACCES)] {
            let name = c(path);
            let args = a3(AT_FDCWD, name.as_ptr() as u64, S_IFCHR, 0);
            expect(sys(Syscall::Mknodat, args), want, path)?;
        }
        // A directory, so that the move itself takes no `MAKE_REG`.
        let whiteout = |old, new| rename_with(old, new, RENAME_WHITEOUT);
        expect(whiteout("/ll/a/d", "/ll/a/e"), 0, "whiteout in a")?;
        expect(whiteout("/ll/b/d", "/ll/b/e"), EACCES, "whiteout in b")?;
        expect(rename("/ll/b/d", "/ll/b/e"), 0, "rename in b")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_whiteout);

/// Without `REFER` nothing moves to another directory, and the answer is the
/// `EXDEV` on which programs copy.
fn smoke_abi_landlock_no_refer() -> TestResult {
    with_tree(|| {
        // Even a ruleset that says nothing about it.
        restrict(ruleset(fs::EXECUTE, 0, 0)?)?;
        expect(rename("/ll/a/f", "/ll/a/g"), 0, "rename in a directory")?;
        expect(link("/ll/a/g", "/ll/a/f"), 0, "link in a directory")?;
        expect(rename("/ll/a/g", "/ll/b/g"), EXDEV, "rename across")?;
        expect(link("/ll/a/g", "/ll/b/g"), EXDEV, "link across")?;
        expect(
            rename_with("/ll/a/f", "/ll/b/f", 2),
            EXDEV,
            "exchange across",
        )?;
        expect(open("/ll/b/g", O_RDONLY), ENOENT, "it moved all the same")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_no_refer);

fn smoke_abi_landlock_refer() -> TestResult {
    with_tree(|| {
        expect(mkdir("/ll/c"), 0, "mkdir")?;
        expect(mkdir("/ll/d"), 0, "mkdir")?;
        let change = fs::REFER | fs::MAKE_REG | fs::REMOVE_FILE;
        let rules = ruleset(change | fs::READ_FILE, 0, 0)?;
        allow(rules, "/ll/a", change)?;
        allow(rules, "/ll/b", change)?;
        // A file would become readable by moving here.
        allow(rules, "/ll/c", change | fs::READ_FILE)?;
        // Nothing may be made here.
        allow(rules, "/ll/d", fs::REFER)?;
        restrict(rules)?;

        expect(rename("/ll/a/f", "/ll/b/g"), 0, "the same rights on both")?;
        expect(link("/ll/b/g", "/ll/a/f"), 0, "link with the same rights")?;
        expect(rename("/ll/a/f", "/ll/c/f"), EXDEV, "it would gain a right")?;
        expect(link("/ll/a/f", "/ll/c/f"), EXDEV, "it would gain a right")?;
        expect(rename("/ll/a/f", "/ll/d/f"), EACCES, "nothing is made in d")?;
        expect(rename("/ll/a/f", "/ll/f"), EACCES, "nothing is made in /ll")?;
        expect(
            rename("/ll/f", "/ll/a/g"),
            EACCES,
            "nothing is removed there",
        )
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_refer);

/// A file without a name is opened again through its descriptor with the rights
/// of the directory it was in, wherever that is by then.
fn smoke_abi_landlock_reopen_nameless() -> TestResult {
    with_tree(|| {
        let reopen = |fd: i64| open(&format!("/proc/self/fd/{fd}"), O_RDONLY);
        let rules = ruleset(fs::READ_FILE, 0, 0)?;
        allow(rules, "/ll/a", fs::READ_FILE)?;
        let shown = open_with("/ll/a/f", O_PATH);
        let hidden = open_with("/ll/b/f", O_PATH);
        let tmpfile = open_with("/ll/b", O_TMPFILE | O_RDWR);
        if shown < 0 || hidden < 0 || tmpfile < 0 {
            return Err("could not open the files");
        }
        restrict(rules)?;
        for file in ["/ll/a/f", "/ll/b/f"] {
            expect(unlink(file, 0), 0, "unlink")?;
        }
        expect(reopen(shown), 0, "a nameless file of an allowed directory")?;
        expect(
            reopen(hidden),
            EACCES,
            "a nameless file of another directory",
        )?;
        expect(reopen(tmpfile), EACCES, "a file that never had a name")?;
        // Another directory at the old path does not change that.
        expect(rename("/ll/b", "/ll/c"), 0, "rename")?;
        expect(rename("/ll/a", "/ll/b"), 0, "rename")?;
        expect(reopen(shown), 0, "after its directory moved")?;
        expect(
            reopen(hidden),
            EACCES,
            "an allowed directory has the old path",
        )?;
        // Nor does one that is made after the file's directory was removed.
        expect(unlink("/ll/c", AT_REMOVEDIR), 0, "rmdir")?;
        expect(rename("/ll/b", "/ll/c"), 0, "rename")?;
        expect(reopen(hidden), EACCES, "a file of a removed directory")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_reopen_nameless);

/// Neither a file handle nor a detached mount gives a descriptor that can be
/// opened again with more rights than the path would.
fn smoke_abi_landlock_reopen_without_path() -> TestResult {
    with_tree(|| {
        const OPEN_TREE_CLONE: u64 = 1;
        const AT_EMPTY_PATH: u64 = 0x1000;
        // A handle is looked up on the mount of a descriptor.
        let on = open_with("/ll", O_RDONLY);
        if on < 0 {
            return Err("the fixture's mount");
        }
        let by_handle = |path: &str| {
            let name = c(path);
            let mut handle = [0u8; 64];
            handle[..4].copy_from_slice(&56u32.to_ne_bytes());
            let mut mount = 0i32;
            let mount = core::ptr::from_mut(&mut mount) as u64;
            let (name, handle) = (name.as_ptr() as u64, handle.as_mut_ptr() as u64);
            match sys(
                Syscall::NameToHandleAt,
                a4(AT_FDCWD, name, handle, mount, 0),
            ) {
                0 => sys(Syscall::OpenByHandleAt, a2(on as u64, handle, 0)),
                errno => errno,
            }
        };
        let clone = |path: &str| {
            let path = c(path);
            let args = a2(AT_FDCWD, path.as_ptr() as u64, OPEN_TREE_CLONE);
            sys(Syscall::OpenTree, args)
        };
        let reopen = |fd: i64, flags: u64| open(&format!("/proc/self/fd/{fd}"), flags);
        let mut buf = [0u8; 256];
        let mut list = |fd: i64| {
            let (buf, len) = (buf.as_mut_ptr() as u64, buf.len() as u64);
            sys(Syscall::Getdents64, a2(fd as u64, buf, len))
        };

        let (shown, hidden) = (clone("/ll/a"), clone("/ll/b"));
        if shown < 0 || hidden < 0 {
            return Err("open_tree");
        }
        let rules = ruleset(fs::READ_FILE | fs::WRITE_FILE | fs::READ_DIR, 0, 0)?;
        allow(rules, "/ll/a", fs::READ_FILE | fs::READ_DIR)?;
        restrict(rules)?;

        expect(by_handle("/ll/b/f"), EACCES, "a handle of a hidden file")?;
        let file = by_handle("/ll/a/f");
        if file < 0 {
            return Err("a handle of a file that may be read");
        }
        expect(reopen(file, O_RDONLY), 0, "to read it again")?;
        expect(reopen(file, O_RDWR), EACCES, "to write it")?;
        // The name that a descriptor has is no proof of where the file is.
        let old = c("");
        let link_as = |new: &str| {
            let new = c(new);
            let (old, new) = (old.as_ptr() as u64, new.as_ptr() as u64);
            sys(
                Syscall::Linkat,
                a4(file as u64, old, AT_FDCWD, new, AT_EMPTY_PATH),
            )
        };
        expect(rename("/ll/a/f", "/ll/a/g"), 0, "rename")?;
        expect(link_as("/ll/a/h"), 0, "a link to the file by its new name")?;
        expect(unlink("/ll/a/g", 0), 0, "unlink")?;
        expect(reopen(file, O_RDONLY), 0, "to read it without a name")?;
        // The copy knows its place too.
        let copy = open_with(&format!("/proc/self/fd/{file}"), O_RDONLY);
        if copy < 0 {
            return Err("to open it once more");
        }
        expect(reopen(copy, O_RDONLY), 0, "to read the copy again")?;
        expect(reopen(copy, O_RDWR), EACCES, "to write the copy")?;
        expect(reopen(file, O_RDWR), EACCES, "to write it without a name")?;

        // A detached mount is an `O_PATH` descriptor.
        expect(list(shown), EBADF, "getdents64 of a detached mount")?;
        // Nothing was checked when that was opened, so it is good for nothing.
        let null = open_with("/dev/null", O_PATH);
        let ioctl = sys(Syscall::Ioctl, a2(null as u64, 0x5401, 0));
        expect(ioctl, EBADF, "ioctl of an O_PATH descriptor")?;
        expect(reopen(shown, O_RDONLY), 0, "an allowed directory")?;
        expect(reopen(hidden, O_RDONLY), EACCES, "a hidden directory")
    })
}
kernel_test_in!(
    "syscall_abi/landlock",
    smoke_abi_landlock_reopen_without_path
);

/// NARF's own `listdir` reads a directory without a descriptor.
fn smoke_abi_landlock_listdir() -> TestResult {
    with_tree(|| {
        let mut buf = [0u8; 128];
        let mut list = |path: &str| {
            let (path, len) = (path.as_ptr() as u64, path.len() as u64);
            let (buf, size) = (buf.as_mut_ptr() as u64, buf.len() as u64);
            sys(Syscall::Listdir, a4(path, len, 0, buf, size))
        };
        let rules = ruleset(fs::READ_DIR, 0, 0)?;
        allow(rules, "/ll/a", fs::READ_DIR)?;
        restrict(rules)?;
        if list("/ll/a") <= 0 {
            return Err("an allowed directory could not be listed");
        }
        expect(list("/ll/b"), EACCES, "another directory")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_listdir);

/// `TRUNCATE` is checked by path, by `O_TRUNC`, and for `ftruncate(2)` by the
/// open that gave the descriptor.
fn smoke_abi_landlock_truncate() -> TestResult {
    with_tree(|| {
        let before = open_with("/ll/b/f", O_RDWR);
        let shown = open_with("/ll/a/f", O_RDWR);
        let rules = ruleset(fs::TRUNCATE, 0, 0)?;
        allow(rules, "/ll/a", fs::TRUNCATE)?;
        restrict(rules)?;
        let ftruncate = |fd: i64| sys(Syscall::Ftruncate, a1(fd as u64, 0));
        for (path, want) in [("/ll/a/f", 0), ("/ll/b/f", EACCES)] {
            let name = c(path);
            let truncated = sys(Syscall::Truncate, a1(name.as_ptr() as u64, 0));
            expect(truncated, want, "truncate")?;
            expect(open(path, O_WRONLY | O_TRUNC), want, "O_TRUNC")?;
            let fd = open_with(path, O_RDWR);
            if fd < 0 {
                return Err("an open without O_TRUNC was refused");
            }
            expect(ftruncate(fd), want, "ftruncate")?;
        }
        expect(ftruncate(before), 0, "ftruncate of a file opened before")?;
        // Without its name a file still has the directory that it was in.
        for (path, fd, want) in [("/ll/a/f", shown, 0), ("/ll/b/f", before, EACCES)] {
            expect(unlink(path, 0), 0, "unlink")?;
            let link = format!("/proc/self/fd/{fd}");
            let name = c(&link);
            let truncated = sys(Syscall::Truncate, a1(name.as_ptr() as u64, 0));
            expect(truncated, want, "truncate of a file without a name")?;
            expect(open(&link, O_WRONLY | O_TRUNC), want, "O_TRUNC of it")?;
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_truncate);

/// A device that was opened without `IOCTL_DEV` takes only what the VFS answers
/// itself, also through a copy of the descriptor.
fn smoke_abi_landlock_ioctl_dev() -> TestResult {
    with_setup(|| {
        const TCGETS: u64 = 0x5401;
        const FIONBIO: u64 = 0x5421;
        let off = 0i32;
        let arg = core::ptr::from_ref(&off) as u64;
        let ioctl = |fd: i64, cmd: u64| sys(Syscall::Ioctl, a2(fd as u64, cmd, arg));
        let before = open_with("/dev/null", O_RDWR);
        if before < 0 {
            return Err("/dev/null did not open");
        }
        let usual = ioctl(before, TCGETS);
        restrict(ruleset(fs::IOCTL_DEV, 0, 0)?)?;
        expect(ioctl(before, TCGETS), usual, "a device opened before")?;
        let fd = open_with("/dev/null", O_RDWR);
        if fd < 0 {
            return Err("only its ioctls were to be refused");
        }
        let copy = sys(Syscall::Dup, a0(fd as u64));
        expect(ioctl(fd, TCGETS), EACCES, "a device ioctl")?;
        expect(ioctl(copy, TCGETS), EACCES, "a device ioctl by a copy")?;
        expect(ioctl(fd, FIONBIO), 0, "an ioctl of the VFS")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_ioctl_dev);

fn smoke_abi_landlock_exec() -> TestResult {
    with_tree(|| {
        let path = c("/ll/prog");
        if call_chmod(path.as_ptr() as u64, 0o755) != Some(0) {
            return Err("the fixture's program could not be made executable");
        }
        let exec = || sys(Syscall::Execve, a2(path.as_ptr() as u64, 0, 0));
        // The file is empty, so nothing is ever run.
        expect(exec(), ENOEXEC, "the fixture's program")?;
        let rules = ruleset(fs::EXECUTE | fs::READ_FILE, 0, 0)?;
        allow(rules, "/ll", fs::EXECUTE | fs::READ_FILE)?;
        restrict(rules)?;
        expect(exec(), ENOEXEC, "an allowed program")?;
        let rules = ruleset(fs::EXECUTE | fs::READ_FILE, 0, 0)?;
        allow(rules, "/ll", fs::READ_FILE)?;
        restrict(rules)?;
        expect(exec(), EACCES, "a program that may only be read")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_exec);

/// A program that is mounted over is judged by where it is, and not by what is
/// mounted there.
fn smoke_abi_landlock_covered_program() -> TestResult {
    use narf_filesystem::{bootstrap_mount_authority, registry};
    with_tree(|| {
        let auth = bootstrap_mount_authority();
        let run = |path: &str, covered_by: &str| {
            let program = crate::handlers::resolve_file_absolute_ext(path, false);
            crate::handlers::set_proc_exe_with_file(FAKE_TASK, path, program);
            registry()
                .bind_mount(&auth, covered_by, path)
                .map_err(|_| "the fixture's mount")
        };
        let shown = run("/ll/a/f", "/ll/b/f")?;
        let result = (|| {
            let rules = ruleset(fs::READ_FILE, 0, 0)?;
            allow(rules, "/ll/a", fs::READ_FILE)?;
            restrict(rules)?;
            expect(open("/proc/self/exe", O_RDONLY), 0, "an allowed program")?;
            let hidden = run("/ll/b/f", "/ll/f")?;
            let hidden_result = expect(open("/proc/self/exe", O_RDONLY), EACCES, "a hidden one");
            let _ = registry().unmount(&hidden, "/ll/b/f");
            hidden_result
        })();
        crate::handlers::set_proc_exe(FAKE_TASK, "/");
        let _ = registry().unmount(&shown, "/ll/a/f");
        result
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_covered_program);

/// Opens of `/ll/a/f`, which is `/ll/b/m/f` as well.
fn through_bind_mount() -> Outcome {
    let rules = ruleset(fs::READ_FILE | fs::WRITE_FILE, 0, 0)?;
    allow(rules, "/ll/a", fs::READ_FILE)?;
    allow(rules, "/ll/b", fs::WRITE_FILE)?;
    restrict(rules)?;
    expect(open("/ll/a/f", O_RDONLY), 0, "at its own place")?;
    expect(open("/ll/a/f", O_WRONLY), EACCES, "at its own place")?;
    // Beneath both here.
    expect(open("/ll/b/m/f", O_RDWR), 0, "through the bind mount")
}

/// A rule is about an inode, so it applies by every mount that shows it, and
/// what is above a mountpoint counts for the mount as well.
fn smoke_abi_landlock_bind_mount() -> TestResult {
    with_tree(|| {
        const MS_BIND: u64 = 1 << 12;
        expect(mkdir("/ll/b/m"), 0, "mkdir")?;
        let (from, to) = (c("/ll/a"), c("/ll/b/m"));
        let bind = a4(from.as_ptr() as u64, to.as_ptr() as u64, 0, MS_BIND, 0);
        expect(sys(Syscall::Mount, bind), 0, "bind mount")?;
        let result = through_bind_mount();
        release(FAKE_TASK);
        let unmounted = sys(Syscall::Umount2, a1(to.as_ptr() as u64, 0));
        result?;
        expect(unmounted, 0, "umount2")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_bind_mount);

/// A domain with rules about files may not rearrange the tree they are about.
fn smoke_abi_landlock_mounts() -> TestResult {
    with_tree(|| {
        const MS_BIND: u64 = 1 << 12;
        let (a, b) = (c("/ll/a"), c("/ll/b"));
        let mount = || {
            let args = a4(a.as_ptr() as u64, b.as_ptr() as u64, 0, MS_BIND, 0);
            sys(Syscall::Mount, args)
        };
        let umount = |path: &String| sys(Syscall::Umount2, a1(path.as_ptr() as u64, 0));
        // Rules about ports have nothing to do with it.
        restrict(ruleset(0, net::ALL, 0)?)?;
        expect(mount(), 0, "mount with rules for ports only")?;
        expect(umount(&b), 0, "umount with rules for ports only")?;
        restrict(ruleset(fs::EXECUTE, 0, 0)?)?;
        expect(mount(), EPERM, "mount")?;
        expect(umount(&c("/ll")), EPERM, "umount2")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_mounts);

fn socket(family: u64, kind: u64) -> Result<i64, &'static str> {
    let fd = sys(Syscall::SocketOpen, a2(family, kind, 0));
    if fd < 0 {
        return Err("socket failed");
    }
    Ok(fd)
}

fn smoke_abi_landlock_tcp_ports() -> TestResult {
    with_setup(|| {
        const ALLOWED: u16 = 47_311;
        const DENIED: u16 = 47_312;
        let loopback = |port: u16| {
            let mut addr = [0u8; 16];
            addr[..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
            addr[2..4].copy_from_slice(&port.to_be_bytes());
            addr[4..8].copy_from_slice(&[127, 0, 0, 1]);
            addr
        };
        let on = |number: Syscall, fd: i64, addr: &[u8; 16], len: u64| {
            sys(number, a2(fd as u64, addr.as_ptr() as u64, len))
        };
        let rules = ruleset(0, net::ALL, 0)?;
        let bind = u64::from(net::BIND_TCP);
        expect(
            add_port_rule(rules, bind, u64::from(ALLOWED)),
            0,
            "port rule",
        )?;
        restrict(rules)?;

        let (tcp, udp) = (socket(AF_INET, SOCK_STREAM)?, socket(AF_INET, SOCK_DGRAM)?);
        let (allowed, denied) = (loopback(ALLOWED), loopback(DENIED));
        expect(
            on(Syscall::SocketBind, tcp, &denied, 16),
            EACCES,
            "bind to a port with no rule",
        )?;
        expect(
            on(Syscall::SocketBind, tcp, &denied, 8),
            EINVAL,
            "bind to half an address",
        )?;
        expect(
            on(Syscall::SocketConnect, tcp, &allowed, 16),
            EACCES,
            "connect to a port that may only be bound to",
        )?;
        for (fd, addr) in [(tcp, &allowed), (udp, &denied)] {
            if on(Syscall::SocketBind, fd, addr, 16) == EACCES {
                return Err("an allowed bind was refused");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_tcp_ports);

/// `struct sockaddr_un`, with its length.
fn unix_addr(name: &[u8]) -> ([u8; 110], u64) {
    let mut addr = [0u8; 110];
    addr[..2].copy_from_slice(&(AF_UNIX as u16).to_ne_bytes());
    addr[2..2 + name.len()].copy_from_slice(name);
    (addr, 2 + name.len() as u64)
}

/// Make a socket of type `kind` that can be reached by `name`.
fn unix_server(kind: u64, name: &[u8]) -> Outcome {
    let fd = socket(AF_UNIX, kind)?;
    let (addr, len) = unix_addr(name);
    let bound = sys(
        Syscall::SocketBind,
        a2(fd as u64, addr.as_ptr() as u64, len),
    );
    expect(bound, 0, "bind of a Unix socket")?;
    if kind == SOCK_STREAM {
        let listening = sys(Syscall::SocketListen, a1(fd as u64, 8));
        expect(listening, 0, "listen on a Unix socket")?;
    }
    Ok(())
}

fn unix_connect(kind: u64, name: &[u8]) -> Result<i64, &'static str> {
    let fd = socket(AF_UNIX, kind)?;
    let (addr, len) = unix_addr(name);
    let result = sys(
        Syscall::SocketConnect,
        a2(fd as u64, addr.as_ptr() as u64, len),
    );
    close(fd);
    Ok(result)
}

fn unix_sendto(fd: i64, name: &[u8]) -> i64 {
    let (addr, len) = unix_addr(name);
    let message = b"m";
    sys(
        Syscall::SocketSend,
        a5(
            fd as u64,
            message.as_ptr() as u64,
            1,
            0,
            addr.as_ptr() as u64,
            len,
        ),
    )
}

/// Abstract addresses are reachable within the domain, and outside of it only
/// by a socket that was connected before.
fn smoke_abi_landlock_abstract_unix() -> TestResult {
    with_setup(|| {
        unix_server(SOCK_STREAM, b"\0ll-out-stream")?;
        unix_server(SOCK_DGRAM, b"\0ll-out-dgram")?;
        let connected = socket(AF_UNIX, SOCK_DGRAM)?;
        let (addr, len) = unix_addr(b"\0ll-out-dgram");
        let args = a2(connected as u64, addr.as_ptr() as u64, len);
        expect(sys(Syscall::SocketConnect, args), 0, "connect before")?;

        restrict(ruleset(0, 0, scope::ABSTRACT_UNIX_SOCKET)?)?;
        unix_server(SOCK_STREAM, b"\0ll-in-stream")?;
        unix_server(SOCK_DGRAM, b"\0ll-in-dgram")?;
        for (kind, name, want) in [
            (SOCK_STREAM, &b"\0ll-out-stream"[..], EPERM),
            (SOCK_DGRAM, &b"\0ll-out-dgram"[..], EPERM),
            (SOCK_STREAM, &b"\0ll-in-stream"[..], 0),
            (SOCK_DGRAM, &b"\0ll-in-dgram"[..], 0),
        ] {
            expect(unix_connect(kind, name)?, want, "connect to a name")?;
        }
        let fresh = socket(AF_UNIX, SOCK_DGRAM)?;
        expect(unix_sendto(fresh, b"\0ll-out-dgram"), EPERM, "sendto out")?;
        expect(unix_sendto(fresh, b"\0ll-in-dgram"), 1, "sendto within")?;
        expect(
            unix_sendto(connected, b"\0ll-out-dgram"),
            1,
            "sendto the peer from before",
        )
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_abstract_unix);

/// `RESOLVE_UNIX`: by path, a socket outside of the domain takes a rule.
fn smoke_abi_landlock_pathname_unix() -> TestResult {
    with_tree(|| {
        for (kind, name) in [
            (SOCK_STREAM, &b"/ll/a/s"[..]),
            (SOCK_STREAM, &b"/ll/b/s"[..]),
            (SOCK_DGRAM, &b"/ll/a/d"[..]),
            (SOCK_DGRAM, &b"/ll/b/d"[..]),
        ] {
            unix_server(kind, name)?;
        }
        expect(symlink("/ll/b/s", "/ll/a/link"), 0, "symlink")?;
        let rules = ruleset(fs::RESOLVE_UNIX, 0, 0)?;
        allow(rules, "/ll/a", fs::RESOLVE_UNIX)?;
        restrict(rules)?;
        unix_server(SOCK_STREAM, b"/ll/b/in")?;
        for (kind, name, want) in [
            (SOCK_STREAM, &b"/ll/a/s"[..], 0),
            (SOCK_STREAM, &b"/ll/b/s"[..], EACCES),
            (SOCK_STREAM, &b"/ll/a/link"[..], EACCES),
            (SOCK_STREAM, &b"/ll/b/in"[..], 0),
            (SOCK_STREAM, &b"/ll/b/none"[..], ENOENT),
            (SOCK_DGRAM, &b"/ll/a/d"[..], 0),
            (SOCK_DGRAM, &b"/ll/b/d"[..], EACCES),
        ] {
            expect(unix_connect(kind, name)?, want, "connect to a path")?;
        }
        let fresh = socket(AF_UNIX, SOCK_DGRAM)?;
        expect(unix_sendto(fresh, b"/ll/a/d"), 1, "sendto with a rule")?;
        expect(unix_sendto(fresh, b"/ll/b/d"), EACCES, "sendto without")
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_pathname_unix);

/// A domain that scopes signals reaches itself and the domains below it.
fn smoke_abi_landlock_signals_and_ptrace() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        let kill = |pid: u64| sys(Syscall::Kill, a1(pid, 0));
        let tgkill = |tgid: u64, tid: u64| sys(Syscall::Tgkill, a2(tgid, tid, SIGUSR1));
        let may_trace = crate::landlock::may_trace;
        expect(kill(OTHER_PID), 0, "kill before")?;
        restrict(ruleset(0, 0, scope::SIGNAL)?)?;
        expect(kill(OTHER_PID), EPERM, "kill out of the domain")?;
        // Threads of a process may always signal each other.
        expect(tgkill(GROUP_PID, SIB_TID), 0, "tgkill of a sibling")?;
        expect(kill(GROUP_PID), 0, "kill of oneself")?;
        if may_trace(LEADER_TASK, OTHER_TASK) {
            return Err("a domain may trace a task outside of it");
        }
        if !may_trace(OTHER_TASK, LEADER_TASK) {
            return Err("a task outside of a domain may not trace it");
        }

        // Put the other process into the same domain, and then deeper.
        drop(crate::cred::set_landlock(
            OTHER_TASK,
            domain_of(LEADER_TASK),
        ));
        expect(kill(OTHER_PID), 0, "kill within the domain")?;
        set_task(OTHER_TASK);
        restrict(ruleset(0, 0, scope::SIGNAL)?)?;
        expect(kill(GROUP_PID), EPERM, "kill out of the inner domain")?;
        set_task(LEADER_TASK);
        expect(kill(OTHER_PID), 0, "kill into the inner domain")?;
        if !may_trace(LEADER_TASK, OTHER_TASK) || may_trace(OTHER_TASK, LEADER_TASK) {
            return Err("tracing does not go from the outer domain inwards only");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/landlock",
    smoke_abi_landlock_signals_and_ptrace
);

/// Without `TSYNC` the domain is the calling thread's alone; with it every
/// thread gets it, in place of what it had.
fn smoke_abi_landlock_tsync() -> TestResult {
    with_groups(|| {
        set_task(LEADER_TASK);
        let rules = ruleset(fs::EXECUTE, 0, 0)?;
        expect(restrict_with(rules, 0), 0, "restrict_self")?;
        if domain_of(SIB_TASK).is_some() {
            return Err("another thread was restricted");
        }
        // Not a thread in the middle of an exec. Without a stack to sleep on,
        // the wait for that ends as if killed.
        let exec = crate::exec_lock::CredGuard::lock_killable(SIB_TASK)
            .map_err(|_| "the credential guard is held")?;
        expect(restrict_with(rules, TSYNC), EINTR, "TSYNC during an exec")?;
        if domain_of(SIB_TASK).is_some() {
            return Err("TSYNC changed a thread in the middle of an exec");
        }
        drop(exec);
        expect(restrict_with(rules, TSYNC), 0, "restrict_self with TSYNC")?;
        let same = match (domain_of(LEADER_TASK), domain_of(SIB_TASK)) {
            (Some(own), Some(sibling)) => Arc::ptr_eq(&own, &sibling),
            _ => false,
        };
        if !same {
            return Err("TSYNC did not give the domain to the other thread");
        }
        if domain_of(OTHER_TASK).is_some() {
            return Err("TSYNC reached another process");
        }
        // A change of credentials does not lose it.
        crate::cred::update(SIB_TASK, |cred| cred.ids.fsuid = 1000);
        if domain_of(SIB_TASK).is_none() {
            return Err("a change of ids ended the restriction");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/landlock", smoke_abi_landlock_tsync);
