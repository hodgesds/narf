// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The key service through its system calls, as several tasks with credentials
//! of their own. The expected values follow security/keys in Linux v7.1-rc5.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use narf_filesystem::procfs::keys::KeyTables;

use super::*;
use crate::abi_test_support::{
    a4, call, kernel_test_in, set_task, Syscall, SyscallArgs, TestResult, FAKE_TASK,
};
use crate::handlers::{__test_set_caps, __test_set_fsids, cred_fork};

type Outcome = Result<(), &'static str>;

/// Two more tasks, which exist as credentials alone.
const SECOND: u64 = FAKE_TASK + 1;
const THIRD: u64 = FAKE_TASK + 2;

/// `KEY_SPEC_*`.
const THREAD: i32 = process::THREAD;
const PROCESS: i32 = process::PROCESS;
const SESSION: i32 = process::SESSION;
const USER: i32 = process::USER;
const USER_SESSION: i32 = process::USER_SESSION;
const AUTHORITY: i32 = process::AUTHORITY;

fn with_keys(body: impl FnOnce() -> Outcome) -> TestResult {
    crate::abi_test_support::with_setup(|| {
        super::init();
        super::__test_keyring_reset();
        let outcome = body();
        set_task(FAKE_TASK);
        super::__test_keyring_reset();
        for task in [SECOND, THIRD] {
            super::forget(task);
            crate::cred::forget_unbound(task);
        }
        outcome
    })
}

/// `task` runs from here on, as the user `uid` without a capability.
fn run_as(task: u64, uid: u32) {
    set_task(task);
    __test_set_fsids(task, uid, uid);
    crate::cred::update(task, |cred| (cred.ids.suid, cred.ids.sgid) = (uid, uid));
    __test_set_caps(task, 0, 0);
}

fn terminated(text: &str) -> Vec<u8> {
    let mut bytes = text.as_bytes().to_vec();
    bytes.push(0);
    bytes
}

/// A serial number or another signed 32-bit argument, as libc passes it.
fn arg(id: i32) -> u64 {
    id as i64 as u64
}

fn add(kind: &str, name: &str, payload: &[u8], ring: i32) -> i64 {
    let (kind, name) = (terminated(kind), terminated(name));
    let args = a4(
        kind.as_ptr() as u64,
        name.as_ptr() as u64,
        payload.as_ptr() as u64,
        payload.len() as u64,
        arg(ring),
    );
    call(Syscall::AddKey.raw(), args).unwrap_or(i64::MIN)
}

/// [`add`] for a key that must be there afterwards.
fn added(kind: &str, name: &str, payload: &[u8], ring: i32) -> Result<i32, &'static str> {
    match add(kind, name, payload, ring) {
        serial @ 3.. => Ok(serial as i32),
        _ => Err("add_key failed"),
    }
}

fn new_ring(name: &str, ring: i32) -> Result<i32, &'static str> {
    added("keyring", name, &[], ring)
}

fn ask(kind: &str, name: &str, callout: Option<&str>, ring: i32) -> i64 {
    let (kind, name) = (terminated(kind), terminated(name));
    let callout = callout.map(terminated);
    let args = SyscallArgs {
        arg0: kind.as_ptr() as u64,
        arg1: name.as_ptr() as u64,
        arg2: callout.as_ref().map_or(0, |text| text.as_ptr() as u64),
        arg3: arg(ring),
        ..Default::default()
    };
    call(Syscall::RequestKey.raw(), args).unwrap_or(i64::MIN)
}

fn ctl(operation: u32, args: [u64; 4]) -> i64 {
    let [a, b, c, d] = args;
    call(Syscall::Keyctl.raw(), a4(u64::from(operation), a, b, c, d)).unwrap_or(i64::MIN)
}

fn ctl2(operation: u32, a: i32, b: i32) -> i64 {
    ctl(operation, [arg(a), arg(b), 0, 0])
}

fn ring_id(id: i32, create: bool) -> i64 {
    ctl2(KEYCTL_GET_KEYRING_ID, id, i32::from(create))
}

fn contents(id: i32) -> Result<Vec<u8>, i64> {
    let mut buffer = alloc::vec![0u8; 256];
    let args = [arg(id), buffer.as_mut_ptr() as u64, buffer.len() as u64, 0];
    match ctl(KEYCTL_READ, args) {
        len @ 0..=256 => {
            buffer.truncate(len as usize);
            Ok(buffer)
        }
        errno => Err(-errno),
    }
}

fn description(id: i32) -> Result<String, i64> {
    let mut buffer = alloc::vec![0u8; 256];
    let args = [arg(id), buffer.as_mut_ptr() as u64, buffer.len() as u64, 0];
    match ctl(KEYCTL_DESCRIBE, args) {
        len @ 1..=256 => {
            buffer.truncate(len as usize - 1);
            Ok(String::from_utf8_lossy(&buffer).into_owned())
        }
        errno => Err(-errno),
    }
}

/// Say which check failed.
fn check(holds: bool, what: &'static str) -> Outcome {
    if holds {
        Ok(())
    } else {
        Err(what)
    }
}

// ── one key ──────────────────────────────────────────────────────

fn smoke_keyring_key_lifecycle() -> TestResult {
    with_keys(|| {
        let key = added("user", "t:one", b"first", SESSION)?;
        check(contents(key) == Ok(b"first".to_vec()), "read-back")?;
        check(
            description(key).as_deref() == Ok("user;0;0;3f010000;t:one"),
            "KEYCTL_DESCRIBE of a new key",
        )?;
        check(
            add("user", "t:one", b"second!", SESSION) == i64::from(key),
            "add_key of the same name must update the key",
        )?;
        check(contents(key) == Ok(b"second!".to_vec()), "the update")?;
        check(
            ask("user", "t:one", None, 0) == i64::from(key),
            "request_key must find the key",
        )?;

        // The length comes back, but nothing is copied without room for all.
        let mut small = [0xAAu8; 3];
        let args = [arg(key), small.as_mut_ptr() as u64, 3, 0];
        check(
            ctl(KEYCTL_READ, args) == 7 && small == [0xAA; 3],
            "KEYCTL_READ into a short buffer",
        )?;

        let new = b"v3";
        let args = [arg(key), new.as_ptr() as u64, 2, 0];
        check(ctl(KEYCTL_UPDATE, args) == 0, "KEYCTL_UPDATE")?;
        check(contents(key) == Ok(b"v3".to_vec()), "the second update")?;

        check(ctl2(KEYCTL_REVOKE, key, 0) == 0, "KEYCTL_REVOKE")?;
        check(contents(key) == Err(EKEYREVOKED), "a revoked key was read")?;
        check(
            ask("user", "t:one", None, 0) == -EKEYREVOKED,
            "request_key for a revoked key",
        )?;
        // A new key takes the name over.
        let next = added("user", "t:one", b"again", SESSION)?;
        check(next != key, "a revoked key came back to life")?;
        check(
            description(key) == Err(ENOKEY),
            "the revoked key outlived its last link",
        )?;

        // Invalidated keys are gone at once, their links a little later.
        check(ctl2(KEYCTL_INVALIDATE, next, 0) == 0, "KEYCTL_INVALIDATE")?;
        check(description(next) == Err(ENOKEY), "an invalidated key")?;
        gc::collect(key::now());
        check(
            contents(SESSION) == Ok(Vec::new()),
            "the link to an invalidated key was not collected",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_key_lifecycle);

fn smoke_keyring_argument_errors() -> TestResult {
    with_keys(|| {
        let long = alloc::vec![b'x'; 32768];
        let cases: &[(&str, &str, &[u8], i32, i64)] = &[
            ("user", "t:e", b"x", 0, EINVAL),
            ("user", "t:e", b"x", process::GROUP, EINVAL),
            ("user", "t:e", b"x", -9, ENOKEY),
            ("user", "t:e", b"x", AUTHORITY, ENOKEY),
            ("user", "t:e", b"", SESSION, EINVAL),
            ("user", "t:e", &long, SESSION, EINVAL),
            ("user", "", b"x", SESSION, EINVAL),
            ("big_key", "t:e", b"x", SESSION, ENODEV),
            (".request_key_auth", "t:e", b"x", SESSION, EPERM),
            ("", "t:e", b"x", SESSION, EINVAL),
            (
                "a-type-name-of-thirty-two-bytes!",
                "t:e",
                b"x",
                SESSION,
                EINVAL,
            ),
            ("keyring", ".t", b"", SESSION, EPERM),
            ("keyring", "t", b"x", SESSION, EINVAL),
            ("logon", "no-service", b"x", SESSION, EINVAL),
            ("logon", ":t", b"x", SESSION, EINVAL),
        ];
        for &(kind, name, payload, ring, errno) in cases {
            check(
                add(kind, name, payload, ring) == -errno,
                "add_key took a bad argument, or with another error",
            )?;
        }
        let args = a4(0, 0, 0, 0, arg(SESSION));
        check(
            call(Syscall::AddKey.raw(), args) == Some(-EFAULT),
            "add_key without a type",
        )?;
        let kind = terminated("user");
        let args = a4(kind.as_ptr() as u64, 0, 0, 1 << 20, arg(SESSION));
        check(
            call(Syscall::AddKey.raw(), args) == Some(-EINVAL),
            "add_key with a megabyte",
        )?;
        // A key is no keyring.
        let key = added("user", "t:e", b"x", SESSION)?;
        check(
            add("user", "t:in", b"x", key) == -ENOTDIR,
            "add_key into a key",
        )?;
        check(ask("other", "t:e", None, 0) == -ENOKEY, "an unknown type")?;
        check(ask("user", "t:none", None, 0) == -ENOKEY, "a missing key")?;

        // Of a logon key, user space gets everything but the contents.
        let logon = added("logon", "svc:t", b"secret", SESSION)?;
        check(contents(logon) == Err(EOPNOTSUPP), "a logon key was read")?;
        check(
            description(logon).as_deref() == Ok("logon;0;0;3d010000;svc:t"),
            "KEYCTL_DESCRIBE of a logon key",
        )?;

        check(ctl(9999, [0; 4]) == -EOPNOTSUPP, "an unknown operation")?;
        check(ctl(KEYCTL_PKEY_QUERY, [0; 4]) == -EOPNOTSUPP, "PKEY_QUERY")?;
        let mut caps = [0xFFu8; 4];
        let args = [caps.as_mut_ptr() as u64, 4, 0, 0];
        check(
            ctl(KEYCTL_CAPABILITIES, args) == 2 && caps == [0xE3, 0x03, 0, 0],
            "KEYCTL_CAPABILITIES",
        )?;
        let mut label = [0xFFu8; 2];
        let args = [arg(key), label.as_mut_ptr() as u64, 2, 0];
        check(
            ctl(KEYCTL_GET_SECURITY, args) == 1 && label == [0, 0xFF],
            "KEYCTL_GET_SECURITY",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_argument_errors);

// ── who may do what ──────────────────────────────────────────────

fn smoke_keyring_permissions() -> TestResult {
    with_keys(|| {
        run_as(FAKE_TASK, 1000);
        let key = added("user", "t:mine", b"secret", SESSION)?;

        // Another user can guess the number, and that is all.
        run_as(SECOND, 1001);
        check(contents(key) == Err(EACCES), "another user read the key")?;
        check(description(key) == Err(EACCES), "another user saw the key")?;
        check(
            ask("user", "t:mine", None, 0) == -ENOKEY,
            "another user found the key",
        )?;
        check(ctl2(KEYCTL_REVOKE, key, 0) == -EACCES, "another's revoke")?;
        check(
            ctl2(KEYCTL_LINK, key, SESSION) == -EACCES,
            "another user linked the key",
        )?;

        // The same user in another session does not possess it.
        run_as(THIRD, 1000);
        check(description(key).is_ok(), "the owner may view the key")?;
        check(
            contents(key) == Err(EACCES),
            "a key read without possession",
        )?;
        check(
            ctl2(KEYCTL_SETPERM, key, 0x3f3f_0000) == -EACCES,
            "KEYCTL_SETPERM without possession",
        )?;

        run_as(FAKE_TASK, 1000);
        check(
            ctl(KEYCTL_SETPERM, [arg(key), 0x4000_0000, 0, 0]) == -EINVAL,
            "KEYCTL_SETPERM took an undefined bit",
        )?;
        check(
            ctl2(KEYCTL_SETPERM, key, 0x3f02_0000) == 0,
            "KEYCTL_SETPERM by the possessor",
        )?;
        check(
            ctl(KEYCTL_CHOWN, [arg(key), 1001, u64::from(u32::MAX), 0]) == -EACCES,
            "a user gave a key away",
        )?;
        run_as(THIRD, 1000);
        check(contents(key).is_ok(), "the owner's right to read")?;
        check(description(key) == Err(EACCES), "the owner's view is gone")?;

        // The administrator can give it away, and the owner loses it.
        set_task(FAKE_TASK);
        __test_set_caps(FAKE_TASK, 1 << 21, 1 << 21);
        check(
            ctl(KEYCTL_CHOWN, [arg(key), 1001, 55, 0]) == 0,
            "KEYCTL_CHOWN",
        )?;
        check(
            description(key).as_deref() == Ok("user;1001;55;3f020000;t:mine"),
            "the new owner",
        )?;
        run_as(THIRD, 1000);
        check(
            contents(key) == Err(EACCES),
            "the old owner's right to read",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_permissions);

// ── the keyrings of tasks and users ──────────────────────────────

fn smoke_keyring_special_ids() -> TestResult {
    with_keys(|| {
        run_as(FAKE_TASK, 1000);
        for id in [THREAD, PROCESS] {
            check(ring_id(id, false) == -ENOKEY, "a keyring nobody made")?;
        }
        // Without a session the user's default one stands in.
        let user_session = ring_id(USER_SESSION, false);
        check(
            user_session > 0 && ring_id(SESSION, false) == user_session,
            "the default session",
        )?;
        let user = ring_id(USER, false);
        check(user > 0 && user != user_session, "the user keyring")?;
        check(
            contents(user_session as i32) == Ok((user as i32).to_ne_bytes().to_vec()),
            "the user's default session must link to the user keyring",
        )?;
        let mine = added("user", "t:user", b"u", USER)?;
        check(
            ask("user", "t:user", None, 0) == i64::from(mine),
            "a key in the user keyring",
        )?;

        // The first key for the session starts one.
        added("user", "t:session", b"s", SESSION)?;
        let session = ring_id(SESSION, false);
        check(
            session > 0 && session != user_session,
            "a session of its own",
        )?;
        check(
            description(session as i32).as_deref() == Ok("keyring;1000;1000;3f030000;_ses"),
            "KEYCTL_DESCRIBE of a session keyring",
        )?;
        let thread = ring_id(THREAD, true);
        let process = ring_id(PROCESS, true);
        check(thread > 0 && process > 0, "thread and process keyrings")?;

        // Another process of the user: the same user, another session.
        run_as(SECOND, 1000);
        check(ring_id(USER, false) == user, "the user keyring is shared")?;
        check(ring_id(SESSION, false) == user_session, "and its session")?;
        check(
            ask("user", "t:session", None, 0) == -ENOKEY,
            "a key of another session",
        )?;
        run_as(THIRD, 1001);
        check(ring_id(USER, false) != user, "another user's keyring")?;

        // fork(2) and clone(CLONE_THREAD).
        cred_fork(FAKE_TASK, SECOND);
        super::fork(SECOND, false);
        set_task(SECOND);
        check(
            [ring_id(THREAD, false), ring_id(PROCESS, false)] == [-ENOKEY; 2]
                && ring_id(SESSION, false) == session,
            "the keyrings of a new process",
        )?;
        cred_fork(FAKE_TASK, THIRD);
        super::fork(THIRD, true);
        set_task(THIRD);
        let own = ring_id(THREAD, false);
        check(
            own > 0
                && own != thread
                && ring_id(PROCESS, false) == process
                && ring_id(SESSION, false) == session,
            "the keyrings of a new thread",
        )?;

        // The thread keyring follows setfsuid(2), and execve(2) drops it.
        set_task(FAKE_TASK);
        __test_set_caps(FAKE_TASK, 1 << 7, 1 << 7);
        let _ = call(Syscall::Setfsuid.raw(), crate::abi_test_support::a0(77));
        check(
            description(thread as i32).as_deref() == Ok("keyring;77;1000;3f010000;_tid"),
            "the thread keyring after setfsuid",
        )?;
        crate::cred::update(FAKE_TASK, |cred| cred.keys.leave_program());
        check(
            [ring_id(THREAD, false), ring_id(PROCESS, false)] == [-ENOKEY; 2]
                && ring_id(SESSION, false) == session,
            "the keyrings of a new program",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_special_ids);

fn smoke_keyring_sessions() -> TestResult {
    with_keys(|| {
        let join = |name: Option<&str>| {
            let name = name.map(terminated);
            let ptr = name.as_ref().map_or(0, |name| name.as_ptr() as u64);
            ctl(KEYCTL_JOIN_SESSION_KEYRING, [ptr, 0, 0, 0])
        };
        run_as(FAKE_TASK, 1000);
        let first = join(None);
        check(first > 0 && join(None) != first, "anonymous sessions")?;
        check(join(Some(".t")) == -EPERM, "a name for the kernel")?;
        let named = join(Some("t:shared"));
        check(named > 0, "a named session")?;
        check(ring_id(SESSION, false) == named, "the session joined")?;

        // Nobody joins it before its maker lets the owner search it, not even
        // the maker.
        run_as(SECOND, 1000);
        check(
            join(Some("t:shared")) != named,
            "a session that is not open",
        )?;
        run_as(FAKE_TASK, 1000);
        check(
            ctl2(KEYCTL_SETPERM, named as i32, 0x3f1b_0000) == 0,
            "KEYCTL_SETPERM of the session",
        )?;
        // Which the maker is in already.
        check(join(Some("t:shared")) == 0, "joining it again")?;
        check(ring_id(SESSION, false) == named, "the same session")?;
        run_as(THIRD, 1000);
        check(join(Some("t:shared")) == named, "joining an open session")?;
        // Of several with the name, the oldest is the one to join.
        for _ in 0..8 {
            let ring = new_ring("t:shared", THREAD)?;
            check(
                ctl2(KEYCTL_SETPERM, ring, 0x3f1b_0000) == 0,
                "KEYCTL_SETPERM of another one",
            )?;
            check(join(None) > 0, "a session in between")?;
            check(join(Some("t:shared")) == named, "a newer keyring won")?;
            check(ctl2(KEYCTL_UNLINK, ring, THREAD) == 0, "KEYCTL_UNLINK")?;
        }

        // KEYCTL_SESSION_TO_PARENT.
        let own = join(None);
        check(
            ctl(KEYCTL_SESSION_TO_PARENT, [0; 4]) == -EPERM,
            "a session for a parent that is not there",
        )?;
        crate::handlers::__test_parent_of_set_with_signal(THIRD, FAKE_TASK, 17);
        check(
            ctl(KEYCTL_SESSION_TO_PARENT, [0; 4]) == 0,
            "KEYCTL_SESSION_TO_PARENT",
        )?;
        set_task(FAKE_TASK);
        check(ring_id(SESSION, false) == own, "the parent's new session")?;
        run_as(THIRD, 1001);
        check(join(None) > 0, "another user's session")?;
        check(
            ctl(KEYCTL_SESSION_TO_PARENT, [0; 4]) == -EPERM,
            "a session for another user's process",
        )?;

        // KEYCTL_GET_PERSISTENT.
        run_as(FAKE_TASK, 1000);
        let args = [u64::from(u32::MAX), arg(SESSION), 0, 0];
        let kept = ctl(KEYCTL_GET_PERSISTENT, args);
        check(
            kept > 0 && ctl(KEYCTL_GET_PERSISTENT, args) == kept,
            "KEYCTL_GET_PERSISTENT",
        )?;
        check(
            description(kept as i32).as_deref()
                == Ok("keyring;1000;65534;1f030000;_persistent.1000"),
            "the persistent keyring",
        )?;
        check(
            ctl(KEYCTL_GET_PERSISTENT, [1001, arg(SESSION), 0, 0]) == -EPERM,
            "another user's persistent keyring",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_sessions);

// ── links ────────────────────────────────────────────────────────

fn smoke_keyring_links() -> TestResult {
    with_keys(|| {
        let a = new_ring("t:a", SESSION)?;
        let b = new_ring("t:b", a)?;
        let key = added("user", "t:k", b"k", b)?;
        check(
            ask("user", "t:k", None, 0) == i64::from(key),
            "a key two keyrings down",
        )?;
        check(ctl2(KEYCTL_LINK, a, b) == -EDEADLK, "a circle of two")?;
        check(ctl2(KEYCTL_LINK, a, a) == -EDEADLK, "a circle of one")?;

        // A key lives as long as its last link.
        check(ctl2(KEYCTL_LINK, key, a) == 0, "KEYCTL_LINK")?;
        check(ctl2(KEYCTL_UNLINK, key, b) == 0, "KEYCTL_UNLINK")?;
        check(ctl2(KEYCTL_UNLINK, key, b) == -ENOENT, "no such link")?;
        check(contents(key).is_ok(), "the key has another link")?;

        check(
            ctl(KEYCTL_MOVE, [arg(key), arg(a), arg(b), 2]) == -EINVAL,
            "an undefined flag",
        )?;
        check(
            ctl(KEYCTL_MOVE, [arg(key), arg(a), arg(b), 0]) == 0,
            "KEYCTL_MOVE",
        )?;
        check(ctl2(KEYCTL_UNLINK, key, a) == -ENOENT, "a link left behind")?;
        let twin = added("user", "t:k", b"twin", a)?;
        let args = [arg(twin), arg(a), arg(b), u64::from(MOVE_EXCL)];
        check(ctl(KEYCTL_MOVE, args) == -EEXIST, "KEYCTL_MOVE_EXCL")?;
        let args = [arg(b), arg(a), arg(b), 0];
        check(ctl(KEYCTL_MOVE, args) == -EDEADLK, "a keyring into itself")?;
        check(ctl2(KEYCTL_UNLINK, key, b) == 0, "the last link")?;
        check(contents(key) == Err(ENOKEY), "a key without links")?;

        // Searching one keyring, with a link for what is found.
        let (kind, name) = (terminated("user"), terminated("t:k"));
        let args = [
            arg(a),
            kind.as_ptr() as u64,
            name.as_ptr() as u64,
            arg(THREAD),
        ];
        check(ctl(KEYCTL_SEARCH, args) == i64::from(twin), "KEYCTL_SEARCH")?;
        check(
            contents(THREAD) == Ok(twin.to_ne_bytes().to_vec()),
            "KEYCTL_SEARCH must link what it finds",
        )?;
        let args = [arg(b), args[1], args[2], 0];
        check(ctl(KEYCTL_SEARCH, args) == -ENOKEY, "a search in vain")?;

        // Sealed, cleared, revoked.
        check(
            ctl(KEYCTL_RESTRICT_KEYRING, [arg(b), args[1], 0, 0]) == -EINVAL,
            "a type without a restriction",
        )?;
        check(
            ctl(KEYCTL_RESTRICT_KEYRING, [arg(b), args[1], args[2], 0]) == -ENOENT,
            "a restriction that the type does not have",
        )?;
        check(ctl2(KEYCTL_RESTRICT_KEYRING, b, 0) == 0, "RESTRICT")?;
        check(ctl2(KEYCTL_RESTRICT_KEYRING, b, 0) == -EEXIST, "twice")?;
        check(ctl2(KEYCTL_LINK, twin, b) == -EPERM, "a sealed keyring")?;
        check(add("user", "t:n", b"n", b) == -EPERM, "a sealed keyring")?;
        check(ctl2(KEYCTL_CLEAR, a, 0) == 0, "KEYCTL_CLEAR")?;
        check(contents(a) == Ok(Vec::new()), "a cleared keyring")?;
        check(contents(b) == Err(ENOKEY), "a keyring without links")?;
        check(ctl2(KEYCTL_CLEAR, twin, 0) == -ENOTDIR, "not a keyring")?;
        check(ctl2(KEYCTL_REVOKE, a, 0) == 0, "revoking a keyring")?;
        check(
            add("user", "t:n", b"n", a) == -EKEYREVOKED,
            "a revoked keyring",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_links);

fn smoke_keyring_nesting() -> TestResult {
    with_keys(|| {
        // Eight keyrings, each in the one before: a search from the first
        // goes six down, and nobody links more than that.
        let mut rings = alloc::vec![new_ring("t:0", SESSION)?];
        for depth in 1..8 {
            let name = format!("t:{depth}");
            // A thread keyring link keeps the deep ones in the task's reach.
            let ring = new_ring(&name, rings[depth - 1])?;
            check(ctl2(KEYCTL_LINK, ring, THREAD) == 0, "a second link")?;
            rings.push(ring);
        }
        check(ctl2(KEYCTL_CLEAR, THREAD, 0) == 0, "KEYCTL_CLEAR")?;
        let other = new_ring("t:other", SESSION)?;
        check(
            ctl2(KEYCTL_LINK, rings[0], other) == -ELOOP,
            "keyrings nested too deep",
        )?;
        check(ctl2(KEYCTL_LINK, rings[1], other) == 0, "nested six deep")?;

        // From the top down there is no such limit, and the last link takes
        // them all without a stack frame for each.
        let mut last = new_ring("t:deep", SESSION)?;
        for _ in 0..500 {
            last = new_ring("t:deep", last)?;
            // It takes the place of the one above, which has the same name.
            check(ctl2(KEYCTL_LINK, last, THREAD) == 0, "the next one down")?;
        }
        for ring in [THREAD, SESSION] {
            check(ctl2(KEYCTL_CLEAR, ring, 0) == 0, "KEYCTL_CLEAR")?;
        }
        check(description(last) == Err(ENOKEY), "a keyring left behind")
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_nesting);

// ── quotas and /proc ─────────────────────────────────────────────

fn table(users: bool) -> String {
    let table = match users {
        true => proc::Tables.key_users(),
        false => proc::Tables.keys(),
    };
    String::from_utf8_lossy(&table.read()).into_owned()
}

fn smoke_keyring_quota() -> TestResult {
    with_keys(|| {
        run_as(FAKE_TASK, 1000);
        let long = alloc::vec![b'x'; 20_000];
        check(
            add("user", "t:long", &long, SESSION) == -EDQUOT,
            "more bytes than the quota",
        )?;
        // The session keyring and the user's two are three of the 200 keys.
        for n in 0..197 {
            added("user", &format!("q:{n:03}"), b"x", SESSION)?;
        }
        check(
            add("user", "q:more", b"x", SESSION) == -EDQUOT,
            "more keys than the quota",
        )?;
        // Each key: its name and the terminator, its contents and its link.
        // Then `_ses`, `_uid.1000`, `_uid_ses.1000` and the link in the last.
        let bytes = 197 * (6 + 1 + 4) + 5 + 10 + 14 + 4;
        let line = format!(" 1000:   200 200/200 200/200 {bytes}/20000\n");
        check(table(true).contains(&line), "/proc/key-users")?;
        check(
            table(true).starts_with("    0: "),
            "root in /proc/key-users",
        )?;

        // What goes makes room again, and nothing is counted twice.
        check(ctl2(KEYCTL_CLEAR, SESSION, 0) == 0, "KEYCTL_CLEAR")?;
        let line = format!(" 1000:     3 3/3 3/200 {}/20000\n", 5 + 10 + 14 + 4);
        check(table(true).contains(&line), "the quota after a clear")?;
        super::__test_keyring_reset();
        check(!table(true).contains(" 1000: "), "a user without keys")
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_quota);

/// A claim on a file system's encryption key is a key of the user who makes
/// it (`add_master_key_user`).
fn smoke_keyring_quota_of_encryption_keys() -> TestResult {
    use narf_filesystem::fscrypt::{KeySpec, Keyring};
    use narf_filesystem::FsError;
    with_keys(|| {
        const UID: u32 = 1002;
        run_as(FAKE_TASK, 1000);
        let ring = Keyring::new();
        let add = |n: u16, uid| {
            let mut raw = [0x5a; 32];
            raw[..2].copy_from_slice(&n.to_le_bytes());
            ring.add(KeySpec::Identifier([0; 16]), &raw, uid)
        };
        // `<identifier>.uid.1002`, its terminator and 64 bytes of contents.
        let each = 32 + 5 + 4 + 1 + 64;
        let room = 20_000 / each;
        let mut first = None;
        for n in 0..room as u16 {
            let spec = add(n, UID).map_err(|_| "a key within the quota")?;
            first.get_or_insert(spec);
        }
        check(
            add(1000, UID) == Err(FsError::QuotaExceeded),
            "more keys than the quota",
        )?;
        let bytes = room * each;
        let line = format!(" {UID}:   {room} {room}/{room} {room}/200 {bytes}/20000\n");
        check(table(true).contains(&line), "/proc/key-users")?;

        // The same key again is the same claim. Another user's is theirs.
        let first = first.ok_or("no key")?;
        check(add(0, UID) == Ok(first), "a key added again")?;
        check(add(0, UID + 1) == Ok(first), "another user's claim")?;

        // A claim that goes makes room for one.
        check(
            ring.begin_remove(&first, Some(UID), false).is_ok(),
            "a claim given up",
        )?;
        check(add(1000, UID).is_ok(), "room after a removal")?;
        check(
            add(1001, UID) == Err(FsError::QuotaExceeded),
            "room for one",
        )?;
        ring.clear();
        let users = table(true);
        check(
            !users.contains(" 1002: ") && !users.contains(" 1003: "),
            "a claim left behind",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_quota_of_encryption_keys);

fn smoke_keyring_proc_keys() -> TestResult {
    with_keys(|| {
        run_as(FAKE_TASK, 1000);
        let key = added("user", "t:p", b"four", SESSION)?;
        let logon = added("logon", "svc:p", b"xy", SESSION)?;
        let ring = new_ring("t:ring", SESSION)?;
        check(
            ctl2(KEYCTL_SET_TIMEOUT, logon, 7200 + 30) == 0,
            "KEYCTL_SET_TIMEOUT",
        )?;
        let lines = [
            format!("{key:08x} I--Q---     1 perm 3f010000  1000  1000 user      t:p: 4\n"),
            format!("{logon:08x} I--Q---     1   2h 3d010000  1000  1000 logon     svc:p: 2\n"),
            format!("{ring:08x} I--Q---     1 perm 3f010000  1000  1000 keyring   t:ring: empty\n"),
        ];
        let seen = table(false);
        for line in &lines {
            check(seen.contains(line), "a line in /proc/keys")?;
        }
        check(seen.contains(" _ses: 3\n"), "the session in /proc/keys")?;

        // The table shows what its opener may see, whoever reads it.
        let opened = proc::Tables.keys();
        run_as(SECOND, 1001);
        let read = String::from_utf8_lossy(&opened.read()).into_owned();
        check(read.contains(&lines[0]), "an open /proc/keys")?;
        let theirs = table(false);
        check(
            !lines.iter().any(|line| theirs.contains(line)),
            "another user's keys in /proc/keys",
        )?;

        // An expired key and, after `gc_delay`, the link to it.
        set_task(FAKE_TASK);
        let expiry = key::now() + 7200 + 30;
        gc::collect(expiry + 200);
        check(description(logon).is_ok(), "a link collected too soon")?;
        gc::collect(expiry + 301);
        check(
            description(logon) == Err(ENOKEY),
            "a link to an expired key",
        )?;
        check(description(key).is_ok(), "a key that does not expire")
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_proc_keys);

// ── keys that user space makes ───────────────────────────────────

/// What `request_key(2)` does before it starts `/sbin/request-key`, and that
/// program's credential for `helper`. Returns the key to be made.
fn request_from(task: u64, helper: u64, name: &str) -> Result<Arc<Key>, &'static str> {
    let cred = crate::cred::snapshot(task);
    let ring = process::join_session(task, &cred, None).map_err(|_| "no session")?;
    let cred = crate::cred::snapshot(task);
    let index = Index::new(Kind::User, name.as_bytes());
    let (key, is_new) =
        request::alloc_or_find(&cred, &index, &ring).map_err(|_| "no key under construction")?;
    check(is_new && key.has(CONSTRUCTING), "the key must be a new one")?;
    let callout = b"make it".to_vec();
    let authority = request::new_authority(task, &cred, &key, callout, &ring)
        .map_err(|_| "no authority for the key")?;
    let spec = ring::spec(1000, 1000, 0x3f03_0000, key::Quota::Overrun);
    let session = ring::alloc(b"_req.t", &spec, 0, None).map_err(|_| "no session for the maker")?;
    ring::link(&session, &authority).map_err(|_| "no link to the authority")?;
    crate::cred::update(helper, |cred| cred.keys = CredKeys::of_helper(session));
    Ok(key)
}

fn smoke_keyring_instantiate() -> TestResult {
    with_keys(|| {
        run_as(FAKE_TASK, 1000);
        let key = request_from(FAKE_TASK, SECOND, "t:made")?;
        let id = key.serial;
        check(
            table(false).contains(&format!("{id:08x} ---QU--")),
            "a key under construction in /proc/keys",
        )?;

        set_task(SECOND);
        let data = b"made";
        let args = [arg(id), data.as_ptr() as u64, 4, 0];
        check(
            ctl(KEYCTL_INSTANTIATE, args) == -EPERM,
            "a key made without the authority",
        )?;
        check(
            ctl2(KEYCTL_ASSUME_AUTHORITY, 5, 0) == -ENOKEY,
            "no authority",
        )?;
        let authority = ctl2(KEYCTL_ASSUME_AUTHORITY, id, 0);
        check(authority > 0, "KEYCTL_ASSUME_AUTHORITY")?;
        check(
            ring_id(AUTHORITY, false) == authority,
            "KEY_SPEC_REQKEY_AUTH_KEY",
        )?;
        check(
            contents(authority as i32) == Ok(b"make it".to_vec()),
            "the callout information",
        )?;
        check(
            description(id).is_ok(),
            "the maker must see the key that it makes",
        )?;
        check(
            table(false).contains(&format!("key:{id:x} pid:")),
            "the authority in /proc/keys",
        )?;
        // Two pieces, as KEYCTL_INSTANTIATE_IOV takes them.
        let iov = [data.as_ptr() as u64, 2, data[2..].as_ptr() as u64, 2];
        let args = [arg(id), iov.as_ptr() as u64, 2, 0];
        check(ctl(KEYCTL_INSTANTIATE_IOV, args) == 0, "INSTANTIATE_IOV")?;
        check(
            ctl(KEYCTL_INSTANTIATE_IOV, args) == -EPERM,
            "the authority is used up",
        )?;
        check(ctl2(KEYCTL_ASSUME_AUTHORITY, id, 0) < 0, "and gone")?;

        set_task(FAKE_TASK);
        check(contents(id) == Ok(b"made".to_vec()), "the finished key")?;
        check(ask("user", "t:made", None, 0) == i64::from(id), "found")?;

        // The maker finds the requestor's keys, and can say no.
        let key = request_from(FAKE_TASK, SECOND, "t:refused")?;
        let theirs = added("user", "t:theirs", b"theirs", SESSION)?;
        let id = key.serial;
        set_task(SECOND);
        check(ctl2(KEYCTL_ASSUME_AUTHORITY, id, 0) > 0, "the authority")?;
        check(
            ask("user", "t:theirs", None, 0) == i64::from(theirs),
            "the requestor's keys",
        )?;
        let refuse = |error: i64| ctl(KEYCTL_REJECT, [arg(id), 60, error as u64, 0]);
        check(refuse(0) == -EINVAL, "no error")?;
        check(refuse(ERESTARTSYS) == -EINVAL, "an error of the kernel's")?;
        check(refuse(EKEYREJECTED) == 0, "KEYCTL_REJECT")?;
        set_task(FAKE_TASK);
        check(
            ask("user", "t:refused", None, 0) == -EKEYREJECTED,
            "a rejected key",
        )?;
        check(contents(id) == Err(EKEYREJECTED), "a rejected key read")
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_instantiate);

fn smoke_keyring_request_without_helper() -> TestResult {
    with_keys(|| {
        run_as(FAKE_TASK, 1000);
        check(
            ask("keyring", "t:ring", Some("x"), 0) == -EPERM,
            "nobody makes keyrings on request",
        )?;
        // The test image has no /sbin/request-key.
        check(
            ask("user", "t:asked", Some("x"), 0) == -ENOENT,
            "request_key without a helper",
        )?;
        // For a minute, everybody knows that there is no such key.
        check(
            ask("user", "t:asked", Some("x"), 0) == -ENOKEY,
            "a negative key",
        )?;
        check(table(false).contains(" t:asked\n"), "a negative key's line")?;
        // Unless somebody adds it.
        let key = added("user", "t:asked", b"here", SESSION)?;
        check(contents(key) == Ok(b"here".to_vec()), "the key added")?;

        // KEYCTL_SET_REQKEY_KEYRING returns the setting before.
        let set = |ring: i32| ctl2(KEYCTL_SET_REQKEY_KEYRING, ring, 0);
        check(set(REQKEY_NO_CHANGE) == 0, "the default setting")?;
        check(set(1) == 0 && set(3) == 1, "KEYCTL_SET_REQKEY_KEYRING")?;
        check(ring_id(THREAD, false) > 0, "its thread keyring")?;
        check(set(6) == -EINVAL && set(-1) == 3, "a group keyring")
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_request_without_helper);

// ── the kernel's own use, and user namespaces ────────────────────

fn smoke_keyring_kernel_lookup() -> TestResult {
    with_keys(|| {
        run_as(FAKE_TASK, 1000);
        let key = added("logon", "dm:t", b"volume key", SESSION)?;
        let found = kernel_key_payload("logon", "dm:t").map(|data| data.to_vec());
        check(found == Ok(b"volume key".to_vec()), "the caller's key")?;
        let data = user_key_payload(key).map(|data| data.to_vec());
        check(data == Ok(b"volume key".to_vec()), "the key by number")?;
        let ring = new_ring("t:ring", SESSION)?;
        check(
            user_key_payload(ring).err() == Some(ENOPROTOOPT),
            "a keyring is no key",
        )?;
        run_as(SECOND, 1001);
        check(
            kernel_key_payload("logon", "dm:t").err() == Some(ENOKEY as i32),
            "another user's key by name",
        )?;
        check(
            user_key_payload(key).err() == Some(EACCES),
            "another user's key by number",
        )
    })
}
kernel_test_in!("syscall_abi", smoke_keyring_kernel_lookup);

#[cfg(feature = "container")]
fn smoke_keyring_user_namespace() -> TestResult {
    use crate::namespaces::{IdMapEntry, UserNamespace, __test_setns_user};
    with_keys(|| {
        run_as(FAKE_TASK, 1000);
        let outside = ring_id(USER, false);
        let key = added("user", "t:out", b"o", USER)?;
        let ns = UserNamespace::new_child(UserNamespace::new_initial(), 1000);
        ns.write_uid_map(alloc::vec![IdMapEntry {
            inner_start: 0,
            outer_start: 1000,
            count: 1,
        }])
        .map_err(|()| "uid_map")?;
        __test_setns_user(FAKE_TASK, ns);
        let inside = ring_id(USER, false);
        check(inside > 0 && inside != outside, "keyrings of the namespace")?;
        check(
            description(inside as i32).as_deref() == Ok("keyring;0;65534;1f3f0000;_uid.0"),
            "the user keyring of a mapped root",
        )?;
        check(ask("user", "t:out", None, 0) == -ENOKEY, "a key outside")?;
        // It is the same user all the same, who still may view the key.
        check(description(key).is_ok(), "the same owner")
    })
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi", smoke_keyring_user_namespace);
