// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — creds group.
use crate::abi_test_support::*;

// ─────────────────────────────────────────────────────────────────────
// Notes on the harness reality these tests pin:
//
// * Credentials ARE reset before every case: `with_setup` runs
//   `init_per_task_state()`, which calls `crate::cred::reset_all()`. A case
//   may therefore drop privilege and rely on the next one starting privileged
//   again.
//
//   This note used to say the opposite — that the tables were globals the
//   harness never reset, and that a set* call could legitimately answer
//   either `0` or `-1` depending on whether boot had initialised them. That
//   reading is what left the set* negative cases below accepting `0` or
//   `-1` interchangeably, i.e. accepting both "the id was set" and
//   "permission denied", so they passed whether or not the permission check
//   existed. The `-1`-means-uninitialised shape is unreachable here.
//
// * A task without a credential of its own has `Caps::boot()` — a full set —
//   so the harness task starts PRIVILEGED. Reaching a
//   `ns_capable_setid(CAP_SETUID)` arm therefore takes a real privilege
//   drop first; see `drop_to_unprivileged_uid`.
//
// * `copy_to_user` / `copy_user_path` validate only canonicality + len,
//   not page residency (see `validate_user_range` — kernel-test pointers
//   are explicitly tolerated), so a kernel stack/heap buffer address is a
//   valid "user" out-pointer here and the copy lands in real memory.
//
// * All of these handlers return their Linux value as `SyscallReturn::ok`
//   (NARF status Ok), so `call()` yields `Some(value)`; a `None` would
//   mean a non-Ok NARF status, which none of these produce.
// ─────────────────────────────────────────────────────────────────────

// A canonical-but-bad (NULL) user pointer the copy helpers reject → -1.
const NULL_PTR: u64 = 0;
// A non-canonical pointer: bits 48..=62 partially set ⇒ EFAULT in
// validate_user_range, so copy_to_user/copy_user_path fail.
const BAD_PTR: u64 = 0x0001_0000_0000_0000;

// ── getuid ───────────────────────────────────────────────────────────
fn smoke_abi_creds_getuid_pos() -> TestResult {
    with_setup(|| {
        let r = call(Syscall::GetUid.raw(), a0(0)).ok_or("getuid not Ok")?;
        if r < 0 {
            return Err("getuid returned negative");
        }
        // Stable across calls.
        let r2 = call(Syscall::GetUid.raw(), a0(0)).ok_or("getuid#2 not Ok")?;
        if r != r2 {
            return Err("getuid not stable");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getuid_pos);

fn smoke_abi_creds_getuid_neg() -> TestResult {
    with_setup(|| {
        // getuid ignores its argument entirely; passing garbage must not
        // change the Ok-status / non-negative result. (No error path
        // exists for getuid — this pins that robustness.)
        let r = call(Syscall::GetUid.raw(), a0(0xDEAD_BEEF)).ok_or("getuid not Ok")?;
        if r < 0 {
            return Err("getuid with junk arg returned negative");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getuid_neg);

// ── getgid ───────────────────────────────────────────────────────────
fn smoke_abi_creds_getgid_pos() -> TestResult {
    with_setup(|| {
        let r = call(Syscall::GetGid.raw(), a0(0)).ok_or("getgid not Ok")?;
        if r < 0 {
            return Err("getgid returned negative");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getgid_pos);

fn smoke_abi_creds_getgid_neg() -> TestResult {
    with_setup(|| {
        let r = call(Syscall::GetGid.raw(), a0(0xDEAD_BEEF)).ok_or("getgid not Ok")?;
        if r < 0 {
            return Err("getgid with junk arg returned negative");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getgid_neg);

// ── geteuid ──────────────────────────────────────────────────────────
fn smoke_abi_creds_geteuid_pos() -> TestResult {
    with_setup(|| {
        let r = call(Syscall::Geteuid.raw(), a0(0)).ok_or("geteuid not Ok")?;
        if r < 0 {
            return Err("geteuid returned negative");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_geteuid_pos);

fn smoke_abi_creds_geteuid_neg() -> TestResult {
    with_setup(|| {
        let r = call(Syscall::Geteuid.raw(), a0(0xDEAD_BEEF)).ok_or("geteuid not Ok")?;
        if r < 0 {
            return Err("geteuid with junk arg returned negative");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_geteuid_neg);

// ── getegid ──────────────────────────────────────────────────────────
fn smoke_abi_creds_getegid_pos() -> TestResult {
    with_setup(|| {
        let r = call(Syscall::Getegid.raw(), a0(0)).ok_or("getegid not Ok")?;
        if r < 0 {
            return Err("getegid returned negative");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getegid_pos);

fn smoke_abi_creds_getegid_neg() -> TestResult {
    with_setup(|| {
        let r = call(Syscall::Getegid.raw(), a0(0xDEAD_BEEF)).ok_or("getegid not Ok")?;
        if r < 0 {
            return Err("getegid with junk arg returned negative");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getegid_neg);

/// `current_ucred()` is on the SysV IPC and Unix-socket hot paths. Real user
/// tasks resolve it through the scheduler-published `Task`; the ABI harness
/// runs outside a user-task stack context, so validate the mirror consumed by
/// that path directly. The scheduler separately pins that the opaque context
/// follows the current task across switches. Credential changes must update
/// the packed mirror atomically, and fork must seed a child before it can run.
fn smoke_abi_creds_current_ucred_task_cache() -> TestResult {
    with_setup(|| {
        const UID: u64 = 1200;
        const GID: u64 = 1300;
        const CHILD_TID: u64 = 0xC4ED_0001;
        const CHILD_PID: u64 = 0xC4ED_1001;

        // Change the gid first: the subsequent uid drop clears the set-id
        // capabilities, exactly as it does for a real process.
        if call(Syscall::Setresgid.raw(), a2(GID, GID, GID)) != Some(0) {
            return Err("setresgid did not seed the task credential cache");
        }
        if call(Syscall::Setresuid.raw(), a2(UID, UID, UID)) != Some(0) {
            return Err("setresuid did not seed the task credential cache");
        }

        let parent = crate::task::__test_cached_identity(FAKE_TASK)
            .ok_or("missing harness Task credential mirror")?;
        if parent != (FAKE_TASK, UID as u32, GID as u32) {
            return Err("credential writes did not update the task-local mirror");
        }

        crate::task::release_task(CHILD_TID);
        let _child = crate::task::Task::new_registered(CHILD_TID, CHILD_PID);
        crate::handlers::cred_fork(FAKE_TASK, CHILD_TID);
        let child = crate::task::__test_cached_identity(CHILD_TID)
            .ok_or("missing child Task credential mirror")?;
        crate::task::release_task(CHILD_TID);
        if child.0 != CHILD_PID {
            return Err("forked child's task-local mirror returned the wrong pid");
        }
        if child.1 != UID as u32 {
            return Err("fork did not seed the child's task-local effective uid");
        }
        if child.2 != GID as u32 {
            return Err("fork did not seed the child's task-local effective gid");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_current_ucred_task_cache);

/// `(uid_t)-1` — "leave this id alone" in the set*re*id / set*res*id family.
const NOCHANGE: u64 = u32::MAX as u64;

// ── setuid ───────────────────────────────────────────────────────────
// These used to accept "0 or -1", on the grounds that the credentials
// might not be initialised. They always are — and -1 is EPERM, so accepting it
// meant the case would still pass if the privileged branch stopped working
// altogether. That is the shape that hid the setfsuid/setregid/setresgid
// bugs: a test that accepts the failure it is meant to rule out.
fn smoke_abi_creds_setuid_pos() -> TestResult {
    with_setup(|| {
        if call(Syscall::SetUid.raw(), a0(0)) != Some(0) {
            return Err("setuid(0) as root should succeed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setuid_pos);

fn smoke_abi_creds_setuid_threaded_drop() -> TestResult {
    with_setup(|| {
        const WORKER: u64 = FAKE_TASK + 1;
        const UID: u64 = 1000;
        set_caps(CAP_SETUID_BIT, CAP_SETUID_BIT);
        crate::handlers::__test_register_thread(FAKE_TASK + 2, WORKER, FAKE_TASK);
        crate::handlers::cred_fork(FAKE_TASK, WORKER);

        // glibc's SIGSETXID handler runs the syscall in the worker before
        // the initiating thread runs it locally.
        set_task(WORKER);
        let inherited = do_capget();
        let worker_ret = call(Syscall::SetUid.raw(), a0(UID));
        let worker_uid = call(Syscall::Geteuid.raw(), a0(0));
        let worker_caps = do_capget();
        set_task(FAKE_TASK);
        let leader_ret = call(Syscall::SetUid.raw(), a0(UID));
        let leader_uid = call(Syscall::Geteuid.raw(), a0(0));
        let leader_caps = do_capget();
        crate::handlers::__test_forget_thread(WORKER);

        if inherited? != (CAP_SETUID_BIT, CAP_SETUID_BIT, 0) {
            return Err("worker did not inherit the caller's capability sets");
        }
        match (worker_ret, leader_ret) {
            (Some(0), Some(0)) => {}
            (Some(0), Some(EPERM)) => return Err("setuid returned 0 in worker, -EPERM in leader"),
            _ => return Err("setuid failed in the worker or leader"),
        }
        if worker_uid != Some(UID as i64) || leader_uid != Some(UID as i64) {
            return Err("setuid did not install the requested uid in both threads");
        }
        if worker_caps? != (0, 0, 0) || leader_caps? != (0, 0, 0) {
            return Err("setuid left capabilities in the worker or leader");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/creds", smoke_abi_creds_setuid_threaded_drop);

fn smoke_abi_creds_setuid_neg() -> TestResult {
    with_setup(|| {
        // `kernel/sys.c::__sys_setuid`: the privileged branch moves all the
        // ids; otherwise the target must already be the real or saved uid,
        // and anything else is -EPERM.
        //
        //   if (ns_capable_setid(old->user_ns, CAP_SETUID)) { ... }
        //   else if (!uid_eq(kuid, old->uid) && !uid_eq(kuid, old->suid))
        //           goto error;
        //
        // NARF implements that. This case did not test it: it called
        // setuid(0xFFFFFFFE) as the privileged harness task and accepted
        // `0` or `-1` — both "the id was set" and "permission denied" — so
        // it passed whether or not the CAP_SETUID check existed.
        drop_to_unprivileged_uid()?;
        // uid == euid == suid == 1000 now, so 2000 is none of the three.
        if call(Syscall::SetUid.raw(), a0(2000)) != Some(EPERM) {
            return Err("unprivileged setuid to an unrelated uid must be -EPERM");
        }
        // The permitted move has to still work, or the assertion above would
        // be satisfied by a check that simply denied everything.
        if call(Syscall::SetUid.raw(), a0(1000)) != Some(0) {
            return Err("unprivileged setuid to the real uid must succeed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setuid_neg);

// ── setgid ───────────────────────────────────────────────────────────
fn smoke_abi_creds_setgid_pos() -> TestResult {
    with_setup(|| {
        if call(Syscall::SetGid.raw(), a0(0)) != Some(0) {
            return Err("setgid(0) as root should succeed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setgid_pos);

fn smoke_abi_creds_setgid_neg() -> TestResult {
    with_setup(|| {
        // `__sys_setgid`: unprivileged is permitted only towards the real or
        // saved gid. Establish both while still privileged, then drop.
        if call(Syscall::Setresgid.raw(), a2(100, 100, 100)) != Some(0) {
            return Err("setresgid should succeed while privileged");
        }
        drop_to_unprivileged_uid()?;
        if call(Syscall::SetGid.raw(), a0(200)) != Some(EPERM) {
            return Err("unprivileged setgid to an unrelated gid must be -EPERM");
        }
        if call(Syscall::SetGid.raw(), a0(100)) != Some(0) {
            return Err("unprivileged setgid to the real gid must succeed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setgid_neg);

// ── setreuid ─────────────────────────────────────────────────────────
fn smoke_abi_creds_setreuid_pos() -> TestResult {
    with_setup(|| {
        // (-1, -1) leaves both unchanged, which `__sys_setreuid` reaches
        // through its permitted branch and therefore succeeds.
        if call(
            Syscall::Setreuid.raw(),
            a1(u32::MAX as u64, u32::MAX as u64),
        ) != Some(0)
        {
            return Err("setreuid(-1, -1) should succeed and change nothing");
        }
        // "Changes nothing" is the half worth pinning: a handler that wrote
        // the sentinel through would set both ids to 4294967295.
        if call(Syscall::GetUid.raw(), a0(0)) != Some(0) {
            return Err("setreuid(-1, -1) altered the real uid");
        }
        if call(Syscall::Geteuid.raw(), a0(0)) != Some(0) {
            return Err("setreuid(-1, -1) altered the effective uid");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setreuid_pos);

fn smoke_abi_creds_setreuid_neg() -> TestResult {
    with_setup(|| {
        // `__sys_setreuid`: a real-uid change is permitted only towards the
        // current real or effective uid.
        //
        //   if (!uid_eq(kruid, old->uid) && !uid_eq(kruid, old->euid) &&
        //       !ns_capable_setid(old->user_ns, CAP_SETUID))
        //           goto error;
        drop_to_unprivileged_uid()?;
        if call(Syscall::Setreuid.raw(), a1(5678, NOCHANGE)) != Some(EPERM) {
            return Err("unprivileged setreuid raising the real uid must be -EPERM");
        }
        if call(Syscall::Setreuid.raw(), a1(1000, NOCHANGE)) != Some(0) {
            return Err("unprivileged setreuid to the current real uid must succeed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setreuid_neg);

// ── setregid ─────────────────────────────────────────────────────────
fn smoke_abi_creds_setregid_pos() -> TestResult {
    with_setup(|| {
        if call(
            Syscall::Setregid.raw(),
            a1(u32::MAX as u64, u32::MAX as u64),
        ) != Some(0)
        {
            return Err("setregid(-1, -1) should succeed and change nothing");
        }
        if call(Syscall::GetGid.raw(), a0(0)) != Some(0) {
            return Err("setregid(-1, -1) altered the real gid");
        }
        if call(Syscall::Getegid.raw(), a0(0)) != Some(0) {
            return Err("setregid(-1, -1) altered the effective gid");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setregid_pos);

fn smoke_abi_creds_setregid_neg() -> TestResult {
    with_setup(|| {
        // `__sys_setregid`, the gid twin of the setreuid arm above.
        if call(Syscall::Setresgid.raw(), a2(100, 100, 100)) != Some(0) {
            return Err("setresgid should succeed while privileged");
        }
        drop_to_unprivileged_uid()?;
        if call(Syscall::Setregid.raw(), a1(5678, NOCHANGE)) != Some(EPERM) {
            return Err("unprivileged setregid raising the real gid must be -EPERM");
        }
        if call(Syscall::Setregid.raw(), a1(100, NOCHANGE)) != Some(0) {
            return Err("unprivileged setregid to the current real gid must succeed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setregid_neg);

// ── setresuid ────────────────────────────────────────────────────────
// Always returns Ok(0), regardless of table init (the write result is
// discarded by the handler).
fn smoke_abi_creds_setresuid_pos() -> TestResult {
    with_setup(|| {
        let r = call(
            Syscall::Setresuid.raw(),
            a2(u32::MAX as u64, u32::MAX as u64, u32::MAX as u64),
        )
        .ok_or("setresuid not Ok")?;
        if r != 0 {
            return Err("setresuid(-1,-1,-1) expected 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setresuid_pos);

fn smoke_abi_creds_setresuid_neg() -> TestResult {
    with_setup(|| {
        // `__sys_setresuid`: without CAP_SETUID, every requested id must
        // already be one of the three the task holds.
        drop_to_unprivileged_uid()?;
        if call(Syscall::Setresuid.raw(), a2(3000, NOCHANGE, NOCHANGE)) != Some(EPERM) {
            return Err("unprivileged setresuid to an unheld uid must be -EPERM");
        }
        // Re-stating an id already held is permitted, so the denial above is
        // about the id being new rather than about the call being refused.
        if call(Syscall::Setresuid.raw(), a2(1000, NOCHANGE, NOCHANGE)) != Some(0) {
            return Err("unprivileged setresuid to an already-held uid must succeed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setresuid_neg);

// ── setresgid ────────────────────────────────────────────────────────
fn smoke_abi_creds_setresgid_pos() -> TestResult {
    with_setup(|| {
        let r = call(
            Syscall::Setresgid.raw(),
            a2(u32::MAX as u64, u32::MAX as u64, u32::MAX as u64),
        )
        .ok_or("setresgid not Ok")?;
        if r != 0 {
            return Err("setresgid(-1,-1,-1) expected 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setresgid_pos);

fn smoke_abi_creds_setresgid_neg() -> TestResult {
    with_setup(|| {
        // `__sys_setresgid`, the gid twin of the setresuid arm above.
        if call(Syscall::Setresgid.raw(), a2(100, 100, 100)) != Some(0) {
            return Err("setresgid should succeed while privileged");
        }
        drop_to_unprivileged_uid()?;
        if call(Syscall::Setresgid.raw(), a2(3000, NOCHANGE, NOCHANGE)) != Some(EPERM) {
            return Err("unprivileged setresgid to an unheld gid must be -EPERM");
        }
        if call(Syscall::Setresgid.raw(), a2(100, NOCHANGE, NOCHANGE)) != Some(0) {
            return Err("unprivileged setresgid to an already-held gid must succeed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setresgid_neg);

/// `setresgid` must write each of the three ids to its own field.
///
/// The handler used to pick egid if given and rgid otherwise, then write
/// that single value to BOTH `gid` and `egid` — so `setresgid(100, 200, -1)`
/// left the real gid at 200 — and it never wrote `sgid` at all. Without a
/// saved gid a privileged caller cannot establish one to drop to and later
/// restore, which is the whole point of the three-id form.
///
/// Run privileged, so what it pins is the assignment rather than the
/// permission check `smoke_abi_creds_setresgid_neg` covers.
fn smoke_abi_creds_setresgid_writes_each_field() -> TestResult {
    with_setup(|| {
        if call(Syscall::Setresgid.raw(), a2(100, 200, 300)) != Some(0) {
            return Err("privileged setresgid(100, 200, 300) should succeed");
        }
        let mut rgid: u32 = 0;
        let mut egid: u32 = 0;
        let mut sgid: u32 = 0;
        let r = call(
            Syscall::Getresgid.raw(),
            a2(
                &mut rgid as *mut u32 as u64,
                &mut egid as *mut u32 as u64,
                &mut sgid as *mut u32 as u64,
            ),
        );
        if r != Some(0) {
            return Err("getresgid should succeed");
        }
        if rgid != 100 {
            return Err("setresgid did not write the real gid to its own field");
        }
        if egid != 200 {
            return Err("setresgid did not write the effective gid to its own field");
        }
        if sgid != 300 {
            return Err("setresgid did not write the saved gid");
        }
        // `new->fsgid = new->egid;` — fsgid follows the effective gid, which
        // is what makes this syscall a DAC decision and not just bookkeeping.
        match call(Syscall::Setfsgid.raw(), a0(NOCHANGE)) {
            Some(200) => Ok(()),
            _ => Err("setresgid did not carry fsgid along with the effective gid"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setresgid_writes_each_field);

/// The gid side of the set*id family must be guarded everywhere, not just in
/// `setgid`.
///
/// `sys_setgid` has always checked CAP_SETGID. `setregid` and `setresgid`
/// did not check anything, so the guard was reachable around: a task that
/// had dropped to an unprivileged uid could still claim any group. This
/// walks all three entry points from one unprivileged state so a future
/// change cannot re-open one of them while the others stay shut.
fn smoke_abi_creds_gid_raise_is_denied_by_every_entry_point() -> TestResult {
    with_setup(|| {
        if call(Syscall::Setresgid.raw(), a2(100, 100, 100)) != Some(0) {
            return Err("setresgid should succeed while privileged");
        }
        drop_to_unprivileged_uid()?;
        // gid == egid == sgid == 100. Group 0 is the interesting target:
        // fsgid follows egid, so taking it would hand the caller the group
        // half of every DAC check over root-group files.
        if call(Syscall::SetGid.raw(), a0(0)) != Some(EPERM) {
            return Err("setgid to group 0 must be -EPERM for an unprivileged task");
        }
        if call(Syscall::Setregid.raw(), a1(0, NOCHANGE)) != Some(EPERM) {
            return Err("setregid to group 0 must be -EPERM for an unprivileged task");
        }
        if call(Syscall::Setregid.raw(), a1(NOCHANGE, 0)) != Some(EPERM) {
            return Err("setregid raising the effective gid to 0 must be -EPERM");
        }
        if call(Syscall::Setresgid.raw(), a2(0, NOCHANGE, NOCHANGE)) != Some(EPERM) {
            return Err("setresgid to group 0 must be -EPERM for an unprivileged task");
        }
        if call(Syscall::Setresgid.raw(), a2(NOCHANGE, NOCHANGE, 0)) != Some(EPERM) {
            return Err("setresgid raising the saved gid to 0 must be -EPERM");
        }
        // And the gid really did not move.
        match call(Syscall::GetGid.raw(), a0(0)) {
            Some(100) => Ok(()),
            _ => Err("a denied gid change moved the real gid anyway"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_creds_gid_raise_is_denied_by_every_entry_point
);

// ── setfsuid ─────────────────────────────────────────────────────────
// Returns the PREVIOUS fsuid; never an errno. `-1` queries only.
fn smoke_abi_creds_setfsuid_pos() -> TestResult {
    with_setup(|| {
        // Query (arg0 == -1) ⇒ returns current fsuid, must be >= 0.
        let r = call(Syscall::Setfsuid.raw(), a0(u32::MAX as u64)).ok_or("setfsuid not Ok")?;
        if r < 0 {
            return Err("setfsuid query returned negative");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setfsuid_pos);

fn smoke_abi_creds_setfsuid_neg() -> TestResult {
    with_setup(|| {
        // `setfsuid` never reports failure in Linux either — the return is
        // the previous fsuid whether the change happened or not. This pins
        // that no-error contract; whether the change is REFUSED is
        // `smoke_abi_creds_setfsuid_unprivileged_cannot_take_another_id`,
        // because this shape of assertion cannot tell the two apart — which
        // is exactly how the missing permission check survived.
        let r = call(Syscall::Setfsuid.raw(), a0(4242)).ok_or("setfsuid not Ok")?;
        if r < 0 {
            return Err("setfsuid(arbitrary) returned an errno");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setfsuid_neg);

// ── setfsgid ─────────────────────────────────────────────────────────
fn smoke_abi_creds_setfsgid_pos() -> TestResult {
    with_setup(|| {
        let r = call(Syscall::Setfsgid.raw(), a0(u32::MAX as u64)).ok_or("setfsgid not Ok")?;
        if r < 0 {
            return Err("setfsgid query returned negative");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setfsgid_pos);

fn smoke_abi_creds_setfsgid_neg() -> TestResult {
    with_setup(|| {
        // NOT a divergence: `setfsgid` has no error path in Linux either —
        // it returns Ok(old fsgid) >= 0 always.
        let r = call(Syscall::Setfsgid.raw(), a0(4242)).ok_or("setfsgid not Ok")?;
        if r < 0 {
            return Err("setfsgid(arbitrary) returned an errno");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setfsgid_neg);

/// An unprivileged task cannot take an fsuid it does not already hold.
///
/// `__sys_setfsuid` permits the change only when the target is one of the
/// caller's OWN four uids, or it holds CAP_SETUID:
///
/// ```text
/// if (uid_eq(kuid, old->uid)  || uid_eq(kuid, old->euid)  ||
///     uid_eq(kuid, old->suid) || uid_eq(kuid, old->fsuid) ||
///     ns_capable_setid(old->user_ns, CAP_SETUID))
/// ```
///
/// NARF wrote the new fsuid unconditionally, which is a privilege
/// escalation and not a conformance gap: `fsuid` is the identity every DAC
/// decision is made against, so `setfsuid(0)` gave an unprivileged task
/// root's file access and defeated the entire permission layer in one call.
///
/// Nothing caught it because the syscall CANNOT report failure — the return
/// is the old fsuid either way — so the only way to test it is to make the
/// call and then look at what fsuid actually became. That is what this case
/// does, and it is why the neighbouring `_neg` case above cannot do it.
fn smoke_abi_creds_setfsuid_unprivileged_cannot_take_another_id() -> TestResult {
    with_setup(|| {
        // Establish a known saved uid while privileged, then drop. After
        // this the task holds uid == euid == suid == fsuid == 1000.
        drop_to_unprivileged_uid()?;
        // The refusal is silent, so read it back. `setfsuid(-1)` is the
        // documented query form.
        let probe = || call(Syscall::Setfsuid.raw(), a0(NOCHANGE));
        if probe() != Some(1000) {
            return Err("the privilege drop should have carried fsuid with it");
        }
        // Root — the id an escalation would want.
        if call(Syscall::Setfsuid.raw(), a0(0)) != Some(1000) {
            return Err("setfsuid must return the PREVIOUS fsuid");
        }
        if probe() != Some(1000) {
            return Err("an unprivileged task took fsuid 0 — root file access");
        }
        // Any other id it does not hold.
        let _ = call(Syscall::Setfsuid.raw(), a0(4242));
        if probe() != Some(1000) {
            return Err("an unprivileged task took an fsuid it does not hold");
        }
        // And the permitted move still works, or the check above would be
        // satisfied by refusing everything: 1000 is the caller's own uid.
        if call(Syscall::Setfsuid.raw(), a0(1000)) != Some(1000) {
            return Err("setfsuid to an id the caller already holds must be allowed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_creds_setfsuid_unprivileged_cannot_take_another_id
);

/// The gid twin: `setfsgid` is the group half of every DAC decision.
fn smoke_abi_creds_setfsgid_unprivileged_cannot_take_another_id() -> TestResult {
    with_setup(|| {
        if call(Syscall::Setresgid.raw(), a2(100, 100, 100)) != Some(0) {
            return Err("setresgid should succeed while privileged");
        }
        drop_to_unprivileged_uid()?;
        let probe = || call(Syscall::Setfsgid.raw(), a0(NOCHANGE));
        if probe() != Some(100) {
            return Err("fsgid should be the gid established while privileged");
        }
        if call(Syscall::Setfsgid.raw(), a0(0)) != Some(100) {
            return Err("setfsgid must return the PREVIOUS fsgid");
        }
        if probe() != Some(100) {
            return Err("an unprivileged task took fsgid 0 — group-0 file access");
        }
        if call(Syscall::Setfsgid.raw(), a0(100)) != Some(100) {
            return Err("setfsgid to the caller's own gid must be allowed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_creds_setfsgid_unprivileged_cannot_take_another_id
);

/// A privileged caller may still lower fsuid and raise it back — the idiom
/// `setfsuid` exists for — and the FS capabilities follow it.
///
/// `cap_task_fix_setuid`'s `LSM_SETID_FS` arm drops `CAP_FS_SET` from the
/// effective set when fsuid leaves root and re-raises it (intersected with
/// permitted) when it returns. Without that the drop is half a drop:
/// CAP_DAC_OVERRIDE is consulted by the same checks fsuid is, so a server
/// that lowered fsuid would walk straight through the permission bits it
/// lowered fsuid to be bound by.
fn smoke_abi_creds_setfsuid_round_trip_moves_fs_caps() -> TestResult {
    const CAP_DAC_OVERRIDE: u32 = 1;
    with_setup(|| {
        // Privileged and at fsuid 0.
        if call(Syscall::Setfsuid.raw(), a0(NOCHANGE)) != Some(0) {
            return Err("the harness task should start at fsuid 0");
        }
        if !crate::handlers::__test_cap_effective(FAKE_TASK, CAP_DAC_OVERRIDE) {
            return Err("the harness task should start holding CAP_DAC_OVERRIDE");
        }
        // Lower fsuid: permitted, because the task holds CAP_SETUID.
        if call(Syscall::Setfsuid.raw(), a0(1000)) != Some(0) {
            return Err("a privileged setfsuid should return the previous fsuid");
        }
        if call(Syscall::Setfsuid.raw(), a0(NOCHANGE)) != Some(1000) {
            return Err("a privileged setfsuid should actually lower fsuid");
        }
        if crate::handlers::__test_cap_effective(FAKE_TASK, CAP_DAC_OVERRIDE) {
            return Err("CAP_DAC_OVERRIDE survived fsuid leaving root");
        }
        // And back: the raise is intersected with permitted, so what the
        // task was allowed to hold comes back.
        if call(Syscall::Setfsuid.raw(), a0(0)) != Some(1000) {
            return Err("raising fsuid back should return the previous fsuid");
        }
        if !crate::handlers::__test_cap_effective(FAKE_TASK, CAP_DAC_OVERRIDE) {
            return Err("CAP_DAC_OVERRIDE did not come back with fsuid 0");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_creds_setfsuid_round_trip_moves_fs_caps
);

// ── getresuid ────────────────────────────────────────────────────────
// Writes the (single) uid into up to three u32 out-pointers; Ok(0) on
// success, Ok(-1) on copy fault. read_uidgid always works, so the
// positive path is deterministic.
fn smoke_abi_creds_getresuid_pos() -> TestResult {
    with_setup(|| {
        let mut ruid: u32 = 0xAAAA_AAAA;
        let mut euid: u32 = 0xBBBB_BBBB;
        let mut suid: u32 = 0xCCCC_CCCC;
        let p0 = &mut ruid as *mut u32 as u64;
        let p1 = &mut euid as *mut u32 as u64;
        let p2 = &mut suid as *mut u32 as u64;
        let r = call(Syscall::Getresuid.raw(), a2(p0, p1, p2)).ok_or("getresuid not Ok")?;
        if r != 0 {
            return Err("getresuid expected 0");
        }
        // All three slots must hold the same uid the get* family reports.
        let uid = call(Syscall::GetUid.raw(), a0(0)).ok_or("getuid not Ok")? as u32;
        if ruid != uid || euid != uid || suid != uid {
            return Err("getresuid did not fill all three slots with uid");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getresuid_pos);

fn smoke_abi_creds_getresuid_neg() -> TestResult {
    with_setup(|| {
        // `kernel/sys.c::SYSCALL_DEFINE3(getresuid)` is three chained `put_user`s
        // and returns their result, so an unwritable out-pointer is -EFAULT.
        // The `-1` sentinel said EPERM, which for a credential QUERY reads as
        // "you may not ask" rather than "your pointer is bad".
        let r = call(Syscall::Getresuid.raw(), a2(BAD_PTR, 0, 0)).ok_or("getresuid not Ok")?;
        if r != EFAULT {
            return Err("getresuid(bad ptr) must return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getresuid_neg);

// ── getresgid ────────────────────────────────────────────────────────
fn smoke_abi_creds_getresgid_pos() -> TestResult {
    with_setup(|| {
        let mut rgid: u32 = 0x1111_1111;
        let mut egid: u32 = 0x2222_2222;
        let mut sgid: u32 = 0x3333_3333;
        let p0 = &mut rgid as *mut u32 as u64;
        let p1 = &mut egid as *mut u32 as u64;
        let p2 = &mut sgid as *mut u32 as u64;
        let r = call(Syscall::Getresgid.raw(), a2(p0, p1, p2)).ok_or("getresgid not Ok")?;
        if r != 0 {
            return Err("getresgid expected 0");
        }
        let gid = call(Syscall::GetGid.raw(), a0(0)).ok_or("getgid not Ok")? as u32;
        if rgid != gid || egid != gid || sgid != gid {
            return Err("getresgid did not fill all three slots with gid");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getresgid_pos);

fn smoke_abi_creds_getresgid_neg() -> TestResult {
    with_setup(|| {
        // As `getresuid` above: `SYSCALL_DEFINE3(getresgid)` returns its
        // `put_user` result, so an unwritable out-pointer is -EFAULT.
        let r = call(Syscall::Getresgid.raw(), a2(BAD_PTR, 0, 0)).ok_or("getresgid not Ok")?;
        if r != EFAULT {
            return Err("getresgid(bad ptr) must return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getresgid_neg);

// ── getgroups / setgroups ────────────────────────────────────────────
fn smoke_abi_creds_getgroups_pos() -> TestResult {
    with_setup(|| {
        let input = [10u32, 20, 30];
        if call(
            Syscall::Setgroups.raw(),
            a1(input.len() as u64, input.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setgroups did not install group list");
        }
        let count = call(Syscall::Getgroups.raw(), a1(0, 0)).ok_or("getgroups count")?;
        if count != input.len() as i64 {
            return Err("getgroups(0,NULL) returned wrong count");
        }
        let mut output = [0u32; 3];
        let n = call(
            Syscall::Getgroups.raw(),
            a1(output.len() as u64, output.as_mut_ptr() as u64),
        )
        .ok_or("getgroups data")?;
        if n != input.len() as i64 || output != input {
            return Err("getgroups did not round-trip group list");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getgroups_pos);

fn smoke_abi_creds_getgroups_neg() -> TestResult {
    with_setup(|| {
        let input = [10u32, 20];
        if call(
            Syscall::Setgroups.raw(),
            a1(input.len() as u64, input.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setgroups setup failed");
        }
        if call(Syscall::Getgroups.raw(), a1(1, BAD_PTR)) != Some(-22) {
            return Err("getgroups undersized list did not return EINVAL");
        }
        if call(Syscall::Getgroups.raw(), a1(2, BAD_PTR)) != Some(-14) {
            return Err("getgroups bad pointer did not return EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getgroups_neg);

// ── setgroups ────────────────────────────────────────────────────────
fn smoke_abi_creds_setgroups_pos() -> TestResult {
    with_setup(|| {
        let input = [7u32, 8];
        if call(
            Syscall::Setgroups.raw(),
            a1(input.len() as u64, input.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setgroups(nonempty) expected 0");
        }
        if call(Syscall::Setgroups.raw(), a1(0, 0)) != Some(0)
            || call(Syscall::Getgroups.raw(), a1(0, 0)) != Some(0)
        {
            return Err("setgroups(0,NULL) did not clear groups");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setgroups_pos);

fn smoke_abi_creds_setgroups_neg() -> TestResult {
    with_setup(|| {
        if call(Syscall::Setgroups.raw(), a1(4, BAD_PTR)) != Some(-14) {
            return Err("setgroups bad pointer did not return EFAULT");
        }
        if call(Syscall::Setgroups.raw(), a1(65_537, BAD_PTR)) != Some(-22) {
            return Err("setgroups above NGROUPS_MAX did not return EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setgroups_neg);

// ── getgroups / setgroups: argument width ────────────────────────────
// `kernel/groups.c` declares `gidsetsize` as a signed `int` in both
// calls. getgroups rejects a negative one outright; setgroups compares
// it as `unsigned` against NGROUPS_MAX, which is what makes a negative
// size EINVAL there. Either way only 32 bits are significant.

fn smoke_abi_creds_getgroups_negative_size_neg() -> TestResult {
    with_setup(|| {
        let input = [10u32, 20];
        if call(
            Syscall::Setgroups.raw(),
            a1(input.len() as u64, input.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setgroups setup failed");
        }
        // `if (gidsetsize < 0) return -EINVAL;` is the FIRST check. Reading
        // the argument as a 64-bit register turned this into an enormous
        // "size" that sailed past the `i > gidsetsize` bound and wrote the
        // whole list into a buffer the caller never sized.
        let mut out = [0u32; 4];
        let p = out.as_mut_ptr() as u64;
        if call(Syscall::Getgroups.raw(), a1((-1i32) as u32 as u64, p)) != Some(EINVAL) {
            return Err("getgroups(-1, buf) must return -EINVAL");
        }
        if call(Syscall::Getgroups.raw(), a1(i32::MIN as u32 as u64, p)) != Some(EINVAL) {
            return Err("getgroups(INT_MIN, buf) must return -EINVAL");
        }
        // Positive control: a roomy buffer still round-trips.
        if call(Syscall::Getgroups.raw(), a1(4, p)) != Some(2) || out[..2] != input {
            return Err("getgroups with a roomy buffer should still succeed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getgroups_negative_size_neg);

fn smoke_abi_creds_getgroups_empty_list_pos() -> TestResult {
    with_setup(|| {
        if call(Syscall::Setgroups.raw(), a1(0, NULL_PTR)) != Some(0) {
            return Err("setgroups(0,NULL) setup failed");
        }
        // `groups_to_user()` copies exactly `ngroups` entries, so with no
        // supplementary groups it never dereferences `grouplist` — this is
        // a successful 0, not EFAULT.
        if call(Syscall::Getgroups.raw(), a1(4, NULL_PTR)) != Some(0) {
            return Err("getgroups(4,NULL) with an empty list should return 0");
        }
        if call(Syscall::Getgroups.raw(), a1(4, BAD_PTR)) != Some(0) {
            return Err("getgroups(4,badptr) with an empty list should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getgroups_empty_list_pos);

fn smoke_abi_creds_setgroups_size_width_pos() -> TestResult {
    with_setup(|| {
        // `(unsigned)gidsetsize > NGROUPS_MAX` reads 32 bits. A caller with
        // junk in the upper half of the register asked for setgroups(0),
        // and Linux honours it; the 64-bit read rejected it as EINVAL.
        if call(Syscall::Setgroups.raw(), a1(1u64 << 32, NULL_PTR)) != Some(0) {
            return Err("setgroups(0 with junk upper bits) should succeed");
        }
        if call(Syscall::Getgroups.raw(), a1(0, NULL_PTR)) != Some(0) {
            return Err("setgroups should have cleared the group list");
        }
        // A negative size is still EINVAL (it compares as a huge unsigned).
        if call(Syscall::Setgroups.raw(), a1((-1i32) as u32 as u64, BAD_PTR)) != Some(EINVAL) {
            return Err("setgroups(-1) must return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setgroups_size_width_pos);

// ── capset / capget: version handshake vs. EPERM vs. EFAULT ──────────
// `kernel/capability.c`. EPERM is a LEGITIMATE answer from capset ("you
// asked about another process"), so it must not double as the generic
// failure value — and the version check runs BEFORE the data pointer is
// touched, so a caller with a stale header learns that first and gets the
// supported version written back.

const CAP_VERSION_3: u32 = 0x2008_0522;

fn smoke_abi_creds_capset_version_before_data_neg() -> TestResult {
    with_setup(|| {
        // `cap_validate_magic()` runs first: a bad version is -EINVAL with
        // the header rewritten, even though `datap` is NULL and would
        // otherwise be -EFAULT.
        let mut hdr = [0u8; 8];
        hdr[..4].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        if call(Syscall::Capset.raw(), a1(hdr.as_mut_ptr() as u64, NULL_PTR)) != Some(EINVAL) {
            return Err("capset(bad version, NULL data) must return -EINVAL, not -EFAULT");
        }
        if u32::from_le_bytes(hdr[..4].try_into().unwrap()) != CAP_VERSION_3 {
            return Err("capset must write the supported version back into the header");
        }
        // With a good version, a null/faulting data pointer is -EFAULT.
        hdr[..4].copy_from_slice(&CAP_VERSION_3.to_le_bytes());
        if call(Syscall::Capset.raw(), a1(hdr.as_mut_ptr() as u64, NULL_PTR)) != Some(EFAULT) {
            return Err("capset(v3, NULL data) must return -EFAULT");
        }
        if call(Syscall::Capset.raw(), a1(hdr.as_mut_ptr() as u64, BAD_PTR)) != Some(EFAULT) {
            return Err("capset(v3, bad data) must return -EFAULT");
        }
        // …and a null header is -EFAULT before anything else.
        if call(Syscall::Capset.raw(), a1(NULL_PTR, NULL_PTR)) != Some(EFAULT) {
            return Err("capset(NULL header) must return -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_creds_capset_version_before_data_neg
);

fn smoke_abi_creds_capget_negative_pid_neg() -> TestResult {
    with_setup(|| {
        // `if (pid < 0) return -EINVAL;` — the header pid is a signed
        // `int`, and a negative one is malformed, not "some other task".
        let mut hdr = [0u8; 8];
        hdr[..4].copy_from_slice(&CAP_VERSION_3.to_le_bytes());
        hdr[4..].copy_from_slice(&(-1i32).to_le_bytes());
        let mut data = [0u8; 24];
        if call(
            Syscall::Capget.raw(),
            a1(hdr.as_mut_ptr() as u64, data.as_mut_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("capget with a negative header pid must return -EINVAL");
        }
        // Positive control: pid 0 (self) still round-trips.
        hdr[4..].copy_from_slice(&0i32.to_le_bytes());
        if call(
            Syscall::Capget.raw(),
            a1(hdr.as_mut_ptr() as u64, data.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("capget(pid=0) should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_capget_negative_pid_neg);

// ── gethostname ──────────────────────────────────────────────────────
// arg0 = buf, arg1 = len. Success ⇒ Ok(hostname byte length). buf==0 or
// len==0 ⇒ Ok(-1); buf too small for name+NUL ⇒ Ok(-1).
fn smoke_abi_creds_gethostname_pos() -> TestResult {
    with_setup(|| {
        let mut buf = [0u8; 128];
        let p = buf.as_mut_ptr() as u64;
        let r = call(Syscall::GetHostname.raw(), a1(p, buf.len() as u64))
            .ok_or("gethostname not Ok")?;
        if r < 0 {
            return Err("gethostname into a roomy buffer should not fail");
        }
        // Returned length is the byte count (excludes the trailing NUL it
        // also writes); the NUL must sit right after it.
        let n = r as usize;
        if n >= buf.len() || buf[n] != 0 {
            return Err("gethostname did not NUL-terminate at returned length");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_gethostname_pos);

fn smoke_abi_creds_gethostname_neg() -> TestResult {
    with_setup(|| {
        // `kernel/sys.c::SYSCALL_DEFINE2(gethostname)` — a buffer with no
        // room for name+NUL is -ENAMETOOLONG (the errno POSIX specifies,
        // and the one glibc's uname()-based gethostname raises). As the
        // bare -1 it reached libc as EPERM, so a caller running the
        // standard grow-the-buffer-and-retry loop gave up instead of
        // retrying with a bigger buffer.
        let mut buf = [0u8; 16];
        let p = buf.as_mut_ptr() as u64;
        let r = call(Syscall::GetHostname.raw(), a1(p, 0)).ok_or("gethostname not Ok")?;
        if r != ENAMETOOLONG {
            return Err("gethostname(buf,0) expected -ENAMETOOLONG");
        }
        // `if (len < 0) return -EINVAL;` — and `len` is a signed `int`.
        // Read as a 64-bit register, -1 became a colossal length that
        // passed the fits-in-the-buffer test and wrote past the array.
        let neg = call(Syscall::GetHostname.raw(), a1(p, (-1i32) as u32 as u64))
            .ok_or("gethostname not Ok")?;
        if neg != EINVAL {
            return Err("gethostname(buf,-1) expected -EINVAL");
        }
        // A destination the copy cannot reach is -EFAULT.
        let r2 = call(Syscall::GetHostname.raw(), a1(NULL_PTR, 64)).ok_or("gethostname not Ok")?;
        if r2 != EFAULT {
            return Err("gethostname(NULL,64) expected -EFAULT");
        }
        let r3 = call(Syscall::GetHostname.raw(), a1(BAD_PTR, 64)).ok_or("gethostname not Ok")?;
        if r3 != EFAULT {
            return Err("gethostname(BAD_PTR,64) expected -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_gethostname_neg);

// ── sethostname ──────────────────────────────────────────────────────
// arg0 = buf (raw bytes, length-delimited — NOT NUL-terminated), arg1 =
// len. Success ⇒ Ok(0). len==0 or len>HOSTNAME_MAX(64) ⇒ Ok(-1).
fn smoke_abi_creds_sethostname_pos() -> TestResult {
    with_setup(|| {
        let name = b"narfbox";
        let r = call(
            Syscall::SetHostname.raw(),
            a1(name.as_ptr() as u64, name.len() as u64),
        )
        .ok_or("sethostname not Ok")?;
        if r != 0 {
            return Err("sethostname(valid) expected 0");
        }
        // Round-trip: gethostname should now read it back.
        let mut buf = [0u8; 64];
        let got = call(
            Syscall::GetHostname.raw(),
            a1(buf.as_mut_ptr() as u64, buf.len() as u64),
        )
        .ok_or("gethostname not Ok")?;
        if got != name.len() as i64 || &buf[..name.len()] != name {
            return Err("sethostname/gethostname round-trip mismatch");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_sethostname_pos);

fn smoke_abi_creds_sethostname_neg() -> TestResult {
    with_setup(|| {
        // len > __NEW_UTS_LEN (64) ⇒ -EINVAL.
        let big = [b'x'; 65];
        if call(
            Syscall::SetHostname.raw(),
            a1(big.as_ptr() as u64, big.len() as u64),
        ) != Some(EINVAL)
        {
            return Err("sethostname(len>64) expected -EINVAL");
        }
        // A faulting name of a valid length ⇒ -EFAULT.
        if call(Syscall::SetHostname.raw(), a1(BAD_PTR, 8)) != Some(EFAULT) {
            return Err("sethostname(faulting name) expected -EFAULT");
        }
        // len == 0 is legal in Linux (sets an empty hostname) ⇒ 0.
        if call(Syscall::SetHostname.raw(), a1(big.as_ptr() as u64, 0)) != Some(0) {
            return Err("sethostname(len=0) expected 0 (empty hostname)");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_sethostname_neg);

// ── uname ────────────────────────────────────────────────────────────
// arg0 = buf (struct utsname, 6 × 65 = 390 bytes). buf==0 ⇒ Ok(-1);
// success ⇒ Ok(0) with Linux's "Linux" sysname.
fn smoke_abi_creds_uname_pos() -> TestResult {
    with_setup(|| {
        let mut buf = [0u8; 6 * 65];
        let r = call(Syscall::Uname.raw(), a0(buf.as_mut_ptr() as u64)).ok_or("uname not Ok")?;
        if r != 0 {
            return Err("uname(valid) expected 0");
        }
        // sysname field (first 65 bytes) must be "Linux\0...".
        if &buf[..5] != b"Linux" || buf[5] != 0 {
            return Err("uname sysname is not Linux");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_uname_pos);

fn smoke_abi_creds_uname_neg() -> TestResult {
    with_setup(|| {
        // NULL buf ⇒ -EFAULT (copy_to_user of the utsname struct).
        if call(Syscall::Uname.raw(), a0(NULL_PTR)) != Some(EFAULT) {
            return Err("uname(NULL) expected -EFAULT");
        }
        // A faulting non-NULL buf is likewise -EFAULT.
        if call(Syscall::Uname.raw(), a0(BAD_PTR)) != Some(EFAULT) {
            return Err("uname(faulting buf) expected -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_uname_neg);

// ── setdomainname ────────────────────────────────────────────────────
// arg0 = buf (length-delimited), arg1 = len. Success ⇒ Ok(0). len==0 or
// len>HOSTNAME_MAX(64) ⇒ Ok(-1).
fn smoke_abi_creds_setdomainname_pos() -> TestResult {
    with_setup(|| {
        let dom = b"narf.local";
        let r = call(
            Syscall::Setdomainname.raw(),
            a1(dom.as_ptr() as u64, dom.len() as u64),
        )
        .ok_or("setdomainname not Ok")?;
        if r != 0 {
            return Err("setdomainname(valid) expected 0");
        }
        // The domainname now flows into uname's 6th field (offset 5*65).
        let mut buf = [0u8; 6 * 65];
        let _ = call(Syscall::Uname.raw(), a0(buf.as_mut_ptr() as u64)).ok_or("uname not Ok")?;
        if &buf[5 * 65..5 * 65 + dom.len()] != dom {
            return Err("setdomainname not reflected in uname domainname field");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setdomainname_pos);

fn smoke_abi_creds_setdomainname_neg() -> TestResult {
    with_setup(|| {
        // len > 64 ⇒ -EINVAL.
        let big = [b'd'; 65];
        if call(
            Syscall::Setdomainname.raw(),
            a1(big.as_ptr() as u64, big.len() as u64),
        ) != Some(EINVAL)
        {
            return Err("setdomainname(len>64) expected -EINVAL");
        }
        // A faulting name of a valid length ⇒ -EFAULT.
        if call(Syscall::Setdomainname.raw(), a1(BAD_PTR, 8)) != Some(EFAULT) {
            return Err("setdomainname(faulting name) expected -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_setdomainname_neg);

// ── umask ────────────────────────────────────────────────────────────
// arg0 = new mask (& 0o777). Returns the PRIOR mask; never an errno. If
// the per-task table is uninitialised it returns UMASK_DEFAULT (0o022)
// and does not persist; if initialised, the value round-trips.
fn smoke_abi_creds_umask_pos() -> TestResult {
    with_setup(|| {
        // Set a known mask, then set again to read the prior value back.
        let _ = call(Syscall::Umask.raw(), a0(0o027)).ok_or("umask not Ok")?;
        let prior = call(Syscall::Umask.raw(), a0(0o022)).ok_or("umask#2 not Ok")?;
        // Either the table persisted our 0o027, or it's uninitialised and
        // we keep getting the 0o022 default. Both are valid Ok shapes.
        if prior != 0o027 && prior != 0o022 {
            return Err("umask prior was neither our set value nor the default");
        }
        if prior < 0 {
            return Err("umask returned negative");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_umask_pos);

/// The umask is in the `fs_struct`: a child starts with its parent's and then
/// has its own, and tasks that share the fs_struct (CLONE_FS) share it.
fn smoke_abi_creds_umask_follows_fs_struct() -> TestResult {
    const CHILD: u64 = 0xE500;
    const THREAD: u64 = 0xE501;
    with_setup(|| {
        let umask = |task: u64, mask: u64| {
            set_task(task);
            call(Syscall::Umask.raw(), a0(mask))
        };
        umask(FAKE_TASK, 0o077);
        crate::handlers::fs_fork(FAKE_TASK, CHILD, false);
        crate::handlers::fs_fork(FAKE_TASK, THREAD, true);
        let child = umask(CHILD, 0o002);
        let thread = umask(THREAD, 0o027);
        let parent = umask(FAKE_TASK, 0o022);
        crate::handlers::__test_fs_release(CHILD);
        crate::handlers::__test_fs_release(THREAD);
        let reused = umask(CHILD, 0o022);
        crate::handlers::__test_fs_release(CHILD);
        set_task(FAKE_TASK);
        if child != Some(0o077) {
            return Err("a child did not inherit the umask");
        }
        if thread != Some(0o077) || parent != Some(0o027) {
            return Err("two threads do not share the umask");
        }
        if reused != Some(0o022) {
            return Err("a umask outlived its fs_struct");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_umask_follows_fs_struct);

fn smoke_abi_creds_umask_neg() -> TestResult {
    with_setup(|| {
        // umask has no error path: high bits beyond 0o777 are masked off
        // and it still returns a valid (non-negative, <= 0o777) prior
        // mask. Pin that the junk high bits do not leak into the return.
        let r = call(Syscall::Umask.raw(), a0(0xFFFF_F123)).ok_or("umask not Ok")?;
        if !(0..=0o777).contains(&r) {
            return Err("umask return outside 0..=0o777");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_umask_neg);

// ── getrandom ────────────────────────────────────────────────────────
// arg0 = buf, arg1 = len, arg2 = flags (ignored). ptr==0 ⇒ Ok(-1);
// len==0 ⇒ Ok(0); len>MAX_USER_COPY ⇒ Ok(-EINVAL); else fills buf and
// returns Ok(len).
fn smoke_abi_creds_getrandom_pos() -> TestResult {
    with_setup(|| {
        let mut buf = [0u8; 32];
        let r = call(
            Syscall::GetRandom.raw(),
            a2(buf.as_mut_ptr() as u64, buf.len() as u64, 0),
        )
        .ok_or("getrandom not Ok")?;
        if r != buf.len() as i64 {
            return Err("getrandom expected to return the requested length");
        }
        // The buffer should no longer be all-zero (probabilistic, but a
        // 256-bit all-zero draw is not a real concern).
        if buf.iter().all(|&b| b == 0) {
            return Err("getrandom left the buffer all-zero");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getrandom_pos);

fn smoke_abi_creds_getrandom_neg() -> TestResult {
    with_setup(|| {
        // `import_ubuf`'s `access_ok` arm: a NULL buffer is -EFAULT.
        let r = call(Syscall::GetRandom.raw(), a2(NULL_PTR, 16, 0)).ok_or("getrandom not Ok")?;
        if r != -14 {
            return Err("getrandom(NULL,16) expected -EFAULT");
        }
        // len==0 with a valid pointer ⇒ Ok(0) (nothing to do).
        let mut one = [0u8; 1];
        let r0 = call(Syscall::GetRandom.raw(), a2(one.as_mut_ptr() as u64, 0, 0))
            .ok_or("getrandom not Ok")?;
        if r0 != 0 {
            return Err("getrandom(buf,0) expected 0");
        }
        // len > MAX_USER_COPY (16 MiB) ⇒ Ok(-EINVAL).
        let r_big = call(
            Syscall::GetRandom.raw(),
            a2(one.as_mut_ptr() as u64, (16 * 1024 * 1024 + 1) as u64, 0),
        )
        .ok_or("getrandom not Ok")?;
        if r_big != EINVAL {
            return Err("getrandom(huge len) expected -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_creds_getrandom_neg);

/// A request of more than one staging chunk fills the whole buffer
/// (`get_random_bytes_user` loops until the iterator is empty).
fn smoke_abi_creds_getrandom_fills_a_large_buffer() -> TestResult {
    with_setup(|| {
        const CHUNK: usize = 64 * 1024;
        let len = 2 * CHUNK + 33;
        let mut buf = alloc::vec![0u8; len + 1];
        let r = call(
            Syscall::GetRandom.raw(),
            a2(buf.as_mut_ptr() as u64, len as u64, 0),
        );
        if r != Some(len as i64) {
            return Err("getrandom did not return the full length");
        }
        // A 256-bit all-zero draw is not a real concern.
        for at in [0, CHUNK, 2 * CHUNK] {
            if buf[at..at + 32].iter().all(|&b| b == 0) {
                return Err("getrandom left part of the buffer unfilled");
            }
        }
        if buf[len] != 0 {
            return Err("getrandom wrote past the buffer");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_creds_getrandom_fills_a_large_buffer
);

// ─────────────────────────────────────────────────────────────────────
// Capability enforcement — security/commoncap.c + kernel/sys.c
//
// Before this existed, the capability store was an ABI round trip: capset
// wrote whatever it was handed, and no syscall consulted the result. The
// tests below pin the two halves that make it a credential instead of a
// buffer — capset refusing to grant, and the call sites consulting it.
//
// The harness task holds `Caps::boot` (the full set) unless a case drops
// it with `__test_set_caps`, which mirrors boot: init is privileged and
// everything else descends from it.
// ─────────────────────────────────────────────────────────────────────

/// Build a v3 capget/capset header + data pair. Data is
/// `{ effective, permitted, inheritable }` x2 (low then high 32 bits).
fn cap_hdr(pid: i32) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&CAP_VERSION_3.to_le_bytes());
    h[4..].copy_from_slice(&pid.to_le_bytes());
    h
}

fn cap_data(effective: u64, permitted: u64, inheritable: u64) -> [u8; 24] {
    let mut d = [0u8; 24];
    for (i, v) in [effective, permitted, inheritable].into_iter().enumerate() {
        d[i * 4..i * 4 + 4].copy_from_slice(&(v as u32).to_le_bytes());
        d[12 + i * 4..12 + i * 4 + 4].copy_from_slice(&((v >> 32) as u32).to_le_bytes());
    }
    d
}

fn do_capset(effective: u64, permitted: u64, inheritable: u64) -> Option<i64> {
    let hdr = cap_hdr(0);
    let data = cap_data(effective, permitted, inheritable);
    call(
        Syscall::Capset.raw(),
        a1(hdr.as_ptr() as u64, data.as_ptr() as u64),
    )
}

/// Read back (effective, permitted, inheritable) via capget.
fn do_capget() -> Result<(u64, u64, u64), &'static str> {
    let hdr = cap_hdr(0);
    let mut data = [0u8; 24];
    match call(
        Syscall::Capget.raw(),
        a1(hdr.as_ptr() as u64, data.as_mut_ptr() as u64),
    ) {
        Some(0) => {}
        _ => return Err("capget failed"),
    }
    let field = |i: usize| {
        let lo = u32::from_le_bytes(data[i * 4..i * 4 + 4].try_into().unwrap()) as u64;
        let hi = u32::from_le_bytes(data[12 + i * 4..12 + i * 4 + 4].try_into().unwrap()) as u64;
        lo | (hi << 32)
    };
    Ok((field(0), field(1), field(2)))
}

const CAP_SETUID_BIT: u64 = 1 << 7;
const CAP_SETGID_BIT: u64 = 1 << 6;
const CAP_SYS_ADMIN_BIT: u64 = 1 << 21;
const CAP_SYS_BOOT_BIT: u64 = 1 << 22;
const CAP_SYS_CHROOT_BIT: u64 = 1 << 18;
const CAP_SYS_TIME_BIT: u64 = 1 << 25;
const CAP_SYS_TTY_CONFIG_BIT: u64 = 1 << 26;

fn drop_all_caps() {
    crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
}

fn set_caps(effective: u64, permitted: u64) {
    crate::handlers::__test_set_caps(FAKE_TASK, effective, permitted);
}

// ── capset: the gate that makes every other check meaningful ─────────

fn smoke_abi_caps_capset_cannot_grant_beyond_permitted() -> TestResult {
    with_setup(|| {
        // `if (!cap_issubset(*permitted, old->cap_permitted)) return -EPERM;`
        //
        // This is THE load-bearing rule. Without it a task hands itself
        // CAP_SETUID and every capable() gate in the tree is decorative:
        // `capset(CAP_SETUID); setuid(0);` would succeed from an
        // unprivileged process.
        drop_all_caps();
        match do_capset(CAP_SETUID_BIT, CAP_SETUID_BIT, 0) {
            Some(-1) => {}
            Some(0) => return Err("capset granted a capability the task did not hold"),
            _ => return Err("capset with an out-of-permitted raise: want -EPERM"),
        }
        // And the store must be unchanged, not partially written.
        match do_capget()? {
            (0, 0, 0) => Ok(()),
            _ => Err("a refused capset still mutated the credential"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_capset_cannot_grant_beyond_permitted
);

fn smoke_abi_caps_capset_may_drop() -> TestResult {
    with_setup(|| {
        // Shrinking pP is always allowed — that is how a privileged
        // service sheds capabilities it no longer needs.
        set_caps(
            CAP_SETUID_BIT | CAP_SETGID_BIT,
            CAP_SETUID_BIT | CAP_SETGID_BIT,
        );
        match do_capset(CAP_SETGID_BIT, CAP_SETGID_BIT, 0) {
            Some(0) => {}
            _ => return Err("capset could not drop a capability"),
        }
        match do_capget()? {
            (e, p, _) if e == CAP_SETGID_BIT && p == CAP_SETGID_BIT => Ok(()),
            _ => Err("capget did not read back the dropped credential"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_capset_may_drop);

fn smoke_abi_caps_capset_drop_is_irreversible() -> TestResult {
    with_setup(|| {
        // The consequence of pP being monotonically shrinking: once
        // dropped, a capability cannot be re-raised. A drop that could be
        // undone is not a drop.
        set_caps(CAP_SETUID_BIT, CAP_SETUID_BIT);
        if do_capset(0, 0, 0) != Some(0) {
            return Err("capset could not drop to the empty set");
        }
        match do_capset(CAP_SETUID_BIT, CAP_SETUID_BIT, 0) {
            Some(-1) => Ok(()),
            Some(0) => Err("a dropped capability was re-raised"),
            _ => Err("re-raising a dropped capability: want -EPERM"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_capset_drop_is_irreversible);

// ── keepcaps: SECURE_KEEP_CAPS retention across a setuid drop ─────────
//
// `security/commoncap.c::cap_emulate_setxuid` clears the permitted and
// effective sets when a task drops off root — UNLESS `issecure(
// SECURE_KEEP_CAPS)`, the securebit that `PR_SET_KEEPCAPS` toggles. This
// is the exact dance `dbus-broker-launch --audit` runs to hand the broker
// one retained capability across a drop to the `messagebus` uid:
//
//   prctl(PR_SET_KEEPCAPS, 1); capset(...); setresgid/setresuid(nonroot);
//   prctl(PR_SET_KEEPCAPS, 0); capset(...)   // re-raise from retained pP
//
// NARF used to ignore keepcaps and always empty pP, so the second capset
// hit `!cap_issubset(*permitted, old->cap_permitted)` and returned EPERM,
// the broker child aborted, the system bus never started, and logind
// fail-looped — no graphical session. cap_emulate_setxuid is driven
// directly here: a real setresuid would strand FAKE_TASK at a non-root uid
// for every later test.

fn smoke_abi_caps_keepcaps_retains_permitted_across_setuid() -> TestResult {
    with_setup(|| {
        const PR_SET_KEEPCAPS: u64 = 8;
        set_caps(CAP_SYS_ADMIN_BIT, CAP_SYS_ADMIN_BIT);
        let _ = call(Syscall::Prctl.raw(), a1(PR_SET_KEEPCAPS, 1));
        // root (euid 0) -> messagebus (uid == euid == suid == 81).
        crate::handlers::__test_cap_emulate_setxuid(FAKE_TASK, (0, 0, 0), (81, 81, 81));
        let got = do_capget();
        // The retained permitted set is what lets the SECOND capset re-raise
        // effective — the call that used to fail EPERM.
        let reraise = do_capset(CAP_SYS_ADMIN_BIT, CAP_SYS_ADMIN_BIT, 0);
        // Restore keepcaps so no later setuid test inherits it (the prctl
        // table is not reset between tests). Runs before any early return.
        let _ = call(Syscall::Prctl.raw(), a1(PR_SET_KEEPCAPS, 0));
        // pP survives; pE is cleared by the euid drop even under keepcaps.
        match got? {
            (0, p, 0) if p == CAP_SYS_ADMIN_BIT => {}
            _ => return Err("keepcaps did not retain the permitted set across setuid"),
        }
        match reraise {
            Some(0) => Ok(()),
            Some(-1) => Err("capset after a keepcaps setuid was refused EPERM"),
            _ => Err("capset after a keepcaps setuid: want 0"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_keepcaps_retains_permitted_across_setuid
);

fn smoke_abi_caps_no_keepcaps_clears_permitted_across_setuid() -> TestResult {
    with_setup(|| {
        // The guard the fix must not break: WITHOUT keepcaps, dropping off
        // root still empties pP/pE, so a re-raise is refused. This is what
        // makes an ordinary `setuid(nonroot)` actually shed privilege.
        const PR_SET_KEEPCAPS: u64 = 8;
        set_caps(CAP_SYS_ADMIN_BIT, CAP_SYS_ADMIN_BIT);
        let _ = call(Syscall::Prctl.raw(), a1(PR_SET_KEEPCAPS, 0));
        crate::handlers::__test_cap_emulate_setxuid(FAKE_TASK, (0, 0, 0), (81, 81, 81));
        match do_capget()? {
            (0, 0, 0) => {}
            _ => return Err("setuid off root without keepcaps left capabilities behind"),
        }
        match do_capset(CAP_SYS_ADMIN_BIT, CAP_SYS_ADMIN_BIT, 0) {
            Some(-1) => Ok(()),
            Some(0) => Err("re-raised a capability that the setuid drop should have removed"),
            _ => Err("capset with an emptied permitted set: want -EPERM"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_no_keepcaps_clears_permitted_across_setuid
);

fn smoke_abi_caps_capset_effective_must_be_within_permitted() -> TestResult {
    with_setup(|| {
        // `if (!cap_issubset(*effective, *permitted)) return -EPERM;`
        // An effective bit with no permitted bit behind it would be a
        // capability the task can exercise but was never granted.
        set_caps(CAP_SETUID_BIT, CAP_SETUID_BIT);
        match do_capset(CAP_SETUID_BIT, 0, 0) {
            Some(-1) => Ok(()),
            Some(0) => Err("capset allowed pE to exceed pP"),
            _ => Err("capset with pE outside pP: want -EPERM"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_capset_effective_must_be_within_permitted
);

fn smoke_abi_caps_capset_inheritable_bounded() -> TestResult {
    with_setup(|| {
        // `if (!cap_issubset(*inheritable, cap_combine(old->cap_inheritable,
        //                    old->cap_permitted))) return -EPERM;`
        // pI cannot name something the task neither holds nor already
        // inherits.
        drop_all_caps();
        match do_capset(0, 0, CAP_SETUID_BIT) {
            Some(-1) => Ok(()),
            Some(0) => Err("capset allowed pI outside pP|pI"),
            _ => Err("capset with an unbacked inheritable bit: want -EPERM"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_capset_inheritable_bounded);

/// `mk_kernel_cap`: capability bits that do not exist are dropped before any
/// rule looks at them, so all ones asks for every capability there is.
fn smoke_abi_caps_capset_ignores_unknown_bits() -> TestResult {
    with_setup(|| {
        const EVERY_CAP: u64 = (1 << 41) - 1;
        set_caps(EVERY_CAP, EVERY_CAP);
        if do_capset(!0, !0, !0) != Some(0) {
            return Err("capset with all ones must not fail for a full credential");
        }
        match do_capget()? {
            (EVERY_CAP, EVERY_CAP, EVERY_CAP) => Ok(()),
            _ => Err("capset stored capability bits that do not exist"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_capset_ignores_unknown_bits);

/// `securebits_need_setpcap`: the two exec bits, which only an interpreter
/// reads, need no CAP_SETPCAP. Their locks hold all the same, and a call that
/// changes nothing does need it.
fn smoke_abi_caps_exec_securebits_are_unprivileged() -> TestResult {
    with_setup(|| {
        const PR_GET_SECUREBITS: u64 = 27;
        const PR_SET_SECUREBITS: u64 = 28;
        const RESTRICT_FILE: u64 = 1 << 8;
        const RESTRICT_FILE_LOCKED: u64 = 1 << 9;
        const DENY_INTERACTIVE: u64 = 1 << 10;
        let set = |bits| call(Syscall::Prctl.raw(), a1(PR_SET_SECUREBITS, bits));
        drop_all_caps();
        if set(RESTRICT_FILE | RESTRICT_FILE_LOCKED) != Some(0) {
            return Err("the exec securebits must need no CAP_SETPCAP");
        }
        if set(RESTRICT_FILE | RESTRICT_FILE_LOCKED) != Some(-1) {
            return Err("setting the same securebits needs CAP_SETPCAP");
        }
        if set(RESTRICT_FILE_LOCKED) != Some(-1) || set(0) != Some(-1) {
            return Err("a locked exec securebit was changed");
        }
        let both = RESTRICT_FILE | RESTRICT_FILE_LOCKED | DENY_INTERACTIVE;
        if set(both | 1) != Some(-1) {
            return Err("SECURE_NOROOT needs CAP_SETPCAP next to an exec bit too");
        }
        if set(both) != Some(0) {
            return Err("the second exec securebit must be independent of the first");
        }
        if call(Syscall::Prctl.raw(), a0(PR_GET_SECUREBITS)) != Some(both as i64) {
            return Err("PR_GET_SECUREBITS did not read back the exec securebits");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_exec_securebits_are_unprivileged
);

/// Every PR_CAP_AMBIENT operation wants its unused arguments to be zero.
fn smoke_abi_caps_ambient_rejects_extra_arguments() -> TestResult {
    with_setup(|| {
        const PR_CAP_AMBIENT: u64 = 47;
        for (op, cap) in [(1, 7), (2, 7), (3, 7), (4, 0)] {
            for (arg4, arg5) in [(1, 0), (0, 1)] {
                let args = a4(PR_CAP_AMBIENT, op, cap, arg4, arg5);
                if call(Syscall::Prctl.raw(), args) != Some(-22) {
                    return Err("PR_CAP_AMBIENT with a fourth or fifth argument: want -EINVAL");
                }
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_ambient_rejects_extra_arguments
);

// ── the capability bounding set (security/commoncap.c) ───────────────

const PR_CAPBSET_READ: u64 = 23;
const PR_CAPBSET_DROP: u64 = 24;
const CAP_SETPCAP_BIT: u64 = 1 << 8;
const CAP_LAST_CAP: u64 = 40;

fn capbset(option: u64, cap: u64) -> Option<i64> {
    call(Syscall::Prctl.raw(), a1(option, cap))
}

/// `cap_prctl_drop`: CAP_SETPCAP is asked for before the capability number is
/// judged, a drop shows in PR_CAPBSET_READ for that capability alone, and
/// neither a second drop nor anything else puts it back.
fn smoke_abi_caps_bounding_set_drop_is_read_back() -> TestResult {
    with_setup(|| {
        const CAP_SYS_ADMIN: u64 = 21;
        const CAP_SYS_BOOT: u64 = 22;
        set_caps(CAP_SYS_ADMIN_BIT, CAP_SYS_ADMIN_BIT);
        if capbset(PR_CAPBSET_READ, CAP_SYS_ADMIN) != Some(1) {
            return Err("a full bounding set must report CAP_SYS_ADMIN");
        }
        if capbset(PR_CAPBSET_DROP, CAP_SYS_ADMIN) != Some(-1) {
            return Err("PR_CAPBSET_DROP without CAP_SETPCAP: want -EPERM");
        }
        if capbset(PR_CAPBSET_DROP, CAP_LAST_CAP + 1) != Some(-1) {
            return Err("CAP_SETPCAP is checked before the capability number");
        }
        if capbset(PR_CAPBSET_READ, CAP_SYS_ADMIN) != Some(1) {
            return Err("a refused drop changed the bounding set");
        }

        set_caps(CAP_SETPCAP_BIT, CAP_SETPCAP_BIT | CAP_SYS_ADMIN_BIT);
        if capbset(PR_CAPBSET_DROP, CAP_LAST_CAP + 1) != Some(-22)
            || capbset(PR_CAPBSET_READ, CAP_LAST_CAP + 1) != Some(-22)
        {
            return Err("an unknown capability number: want -EINVAL");
        }
        for _ in 0..2 {
            if capbset(PR_CAPBSET_DROP, CAP_SYS_ADMIN) != Some(0) {
                return Err("PR_CAPBSET_DROP with CAP_SETPCAP must succeed");
            }
            if capbset(PR_CAPBSET_READ, CAP_SYS_ADMIN) != Some(0) {
                return Err("a dropped capability still reads as bounded");
            }
        }
        if capbset(PR_CAPBSET_READ, CAP_SYS_BOOT) != Some(1) {
            return Err("the drop took another capability with it");
        }
        // The drop limits what can be gained later, not what is held now.
        match do_capget()? {
            (e, p, 0) if e == CAP_SETPCAP_BIT && p == CAP_SETPCAP_BIT | CAP_SYS_ADMIN_BIT => {}
            _ => return Err("PR_CAPBSET_DROP must leave the held sets alone"),
        }
        // `/proc/<pid>/status` CapBnd.
        let query = narf_filesystem::procfs::TaskInfoQuery::Basic;
        let info = crate::handlers::proc_task_info(FAKE_TASK, query)
            .ok_or("no /proc entry for the test task")?;
        if info.caps[3] != ((1 << (CAP_LAST_CAP + 1)) - 1) & !CAP_SYS_ADMIN_BIT {
            return Err("CapBnd does not show the drop");
        }
        // copy_creds: the child is bounded as its parent is.
        const CHILD: u64 = 0xCAB5;
        crate::handlers::cred_fork(FAKE_TASK, CHILD);
        if crate::handlers::task_bounding(CHILD) & CAP_SYS_ADMIN_BIT != 0 {
            return Err("a fork child got the dropped capability back");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_bounding_set_drop_is_read_back);

/// `cap_capset`'s two inheritable rules. CAP_SETPCAP lifts the first
/// (`cap_inh_is_capped`), so its holder may make a capability inheritable
/// that it does not have permitted. Nothing lifts the second: a capability
/// outside the bounding set cannot become inheritable.
fn smoke_abi_caps_capset_inheritable_follows_bounding_set() -> TestResult {
    with_setup(|| {
        const CAP_SETUID: u64 = 7;
        set_caps(CAP_SETPCAP_BIT, CAP_SETPCAP_BIT);
        if do_capset(CAP_SETPCAP_BIT, CAP_SETPCAP_BIT, CAP_SETUID_BIT) != Some(0) {
            return Err("CAP_SETPCAP must allow pI from the bounding set");
        }
        if do_capset(CAP_SETPCAP_BIT, CAP_SETPCAP_BIT, 0) != Some(0) {
            return Err("clearing the inheritable set failed");
        }
        if capbset(PR_CAPBSET_DROP, CAP_SETUID) != Some(0) {
            return Err("PR_CAPBSET_DROP(CAP_SETUID) failed");
        }
        match do_capset(CAP_SETPCAP_BIT, CAP_SETPCAP_BIT, CAP_SETUID_BIT) {
            Some(-1) => Ok(()),
            Some(0) => Err("a capability outside the bounding set became inheritable"),
            _ => Err("pI outside the bounding set: want -EPERM"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_capset_inheritable_follows_bounding_set
);

/// The point of the drop: root gets `pP' = cap_bset | pI` at every execve, so
/// only the bounding set stops it from regaining what it gave up.
fn smoke_abi_caps_bounding_set_limits_root_exec() -> TestResult {
    with_memfs("/capbset", "capbset", &[("prog", b"\x7fELF")], || {
        let task = FAKE_TASK;
        let run = || {
            let (euid, _, _, effective) =
                crate::handlers::__test_bprm_fill_uid(task, "/capbset/prog");
            (
                euid,
                effective,
                crate::handlers::__test_caps_permitted(task),
            )
        };
        let outcome = (|| {
            // Control: a root task that only narrowed pP and pE is root again
            // after exec.
            set_caps(CAP_SETPCAP_BIT, CAP_SETPCAP_BIT);
            let (euid, effective, permitted) = run();
            if euid != 0 || effective & permitted & CAP_SYS_ADMIN_BIT == 0 {
                return Err("root did not regain its bounding set at exec");
            }
            if capbset(PR_CAPBSET_DROP, 21 /* CAP_SYS_ADMIN */) != Some(0) {
                return Err("PR_CAPBSET_DROP(CAP_SYS_ADMIN) failed");
            }
            for _ in 0..2 {
                let (_, effective, permitted) = run();
                if (effective | permitted) & CAP_SYS_ADMIN_BIT != 0 {
                    return Err("exec gave root a capability outside its bounding set");
                }
                if effective & permitted & CAP_SYS_BOOT_BIT == 0 {
                    return Err("exec lost a capability that was not dropped");
                }
            }
            Ok(())
        })();
        crate::handlers::__test_caps_reset();
        outcome
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_bounding_set_limits_root_exec);

/// `ns_capable(current_user_ns(), CAP_SETPCAP)`: a credential is governed by
/// its own user namespace, so the root of a container may narrow its bounding
/// set and lock its securebits without host privilege. A new user namespace
/// starts with the full bounding set (`set_cred_user_ns`).
#[cfg(feature = "container")]
fn smoke_abi_caps_bounding_set_is_the_user_namespaces_own() -> TestResult {
    with_setup(|| {
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const PR_SET_SECUREBITS: u64 = 28;
        const PR_GET_SECUREBITS: u64 = 27;
        const NOROOT_AND_LOCK: u64 = 0b11;
        const CAP_SYS_ADMIN: u64 = 21;
        set_caps(CAP_SETPCAP_BIT, CAP_SETPCAP_BIT);
        if capbset(PR_CAPBSET_DROP, CAP_SYS_ADMIN) != Some(0) {
            return Err("PR_CAPBSET_DROP with CAP_SETPCAP must succeed");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_SECUREBITS, NOROOT_AND_LOCK)) != Some(0) {
            return Err("PR_SET_SECUREBITS with CAP_SETPCAP must succeed");
        }
        if do_capset(0, 0, 0) != Some(0) {
            return Err("giving up every capability failed");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_SECUREBITS, NOROOT_AND_LOCK)) != Some(-1) {
            return Err("PR_SET_SECUREBITS without CAP_SETPCAP: want -EPERM");
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
            return Err("unshare(CLONE_NEWUSER) failed");
        }
        if capbset(PR_CAPBSET_READ, CAP_SYS_ADMIN) != Some(1) {
            return Err("a new user namespace must start with the full bounding set");
        }
        if call(Syscall::Prctl.raw(), a0(PR_GET_SECUREBITS)) != Some(0) {
            return Err("a new user namespace must start with the default securebits");
        }
        if capbset(PR_CAPBSET_DROP, CAP_SYS_ADMIN) != Some(0)
            || capbset(PR_CAPBSET_READ, CAP_SYS_ADMIN) != Some(0)
        {
            return Err("the owner of a user namespace could not drop from its bounding set");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_SECUREBITS, 1)) != Some(0) {
            return Err("the owner of a user namespace could not set its securebits");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_SECUREBITS, 0)) != Some(0) {
            return Err("clearing an unlocked securebit failed");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_bounding_set_is_the_user_namespaces_own
);

// ── setuid / setgid: the CAP_SETUID rule from kernel/sys.c ───────────

fn smoke_abi_caps_setuid_unprivileged_is_eperm() -> TestResult {
    with_setup(|| {
        // `else if (!uid_eq(kuid, old->uid) && !uid_eq(kuid, new->suid))
        //          goto error;`  /* -EPERM */
        // The harness task is uid 0 / suid 0, so 4242 is neither.
        drop_all_caps();
        match call(Syscall::SetUid.raw(), a0(4242)) {
            Some(-1) => Ok(()),
            Some(0) => Err("an unprivileged task changed its uid to an arbitrary id"),
            _ => Err("unprivileged setuid: want -EPERM"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_setuid_unprivileged_is_eperm);

fn smoke_abi_caps_setuid_needs_capset_first_and_capset_refuses() -> TestResult {
    with_setup(|| {
        // The composed attack the whole design exists to stop: ask for the
        // capability, then use it. Both halves must refuse.
        drop_all_caps();
        if do_capset(CAP_SETUID_BIT, CAP_SETUID_BIT, 0) == Some(0) {
            return Err("capset self-granted CAP_SETUID");
        }
        match call(Syscall::SetUid.raw(), a0(0xFFFF_FFFE)) {
            Some(-1) => Ok(()),
            Some(0) => Err("capset+setuid escalated an unprivileged task"),
            _ => Err("setuid after a refused capset: want -EPERM"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_setuid_needs_capset_first_and_capset_refuses
);

fn smoke_abi_caps_setuid_privileged_moves_every_id() -> TestResult {
    with_setup(|| {
        // `new->suid = new->uid = kuid; ... new->fsuid = new->euid = kuid;`
        // With CAP_SETUID the change is total, which is what makes it
        // irreversible: no id is left holding the old value to return to.
        set_caps(CAP_SETUID_BIT, CAP_SETUID_BIT);
        if call(Syscall::SetUid.raw(), a0(1000)) != Some(0) {
            return Err("privileged setuid failed");
        }
        let (mut r, mut e, mut s) = (0u32, 0u32, 0u32);
        if call(
            Syscall::Getresuid.raw(),
            a2(
                &mut r as *mut u32 as u64,
                &mut e as *mut u32 as u64,
                &mut s as *mut u32 as u64,
            ),
        ) != Some(0)
        {
            return Err("getresuid failed");
        }
        if (r, e, s) == (1000, 1000, 1000) {
            Ok(())
        } else {
            Err("privileged setuid did not move real, effective AND saved uid")
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_setuid_privileged_moves_every_id
);

fn smoke_abi_caps_setuid_unprivileged_restore_from_saved() -> TestResult {
    with_setup(|| {
        // The reason the saved uid has to be a real field: an unprivileged
        // caller may switch to `old->suid`, and only euid/fsuid move. That
        // is a set-uid program dropping privilege reversibly.
        //
        // Reach the state the way a real program does — a privileged
        // setresuid(-1, 1000, 0) leaves suid 0 behind — then drop caps.
        set_caps(CAP_SETUID_BIT, CAP_SETUID_BIT);
        if call(Syscall::Setresuid.raw(), a2(u32::MAX as u64, 1000, 0)) != Some(0) {
            return Err("setresuid setup failed");
        }
        drop_all_caps();
        // suid is 0, so switching back to 0 is permitted without CAP_SETUID.
        if call(Syscall::SetUid.raw(), a0(0)) != Some(0) {
            return Err("unprivileged setuid to the SAVED uid was refused");
        }
        let (mut r, mut e, mut s) = (9u32, 9u32, 9u32);
        if call(
            Syscall::Getresuid.raw(),
            a2(
                &mut r as *mut u32 as u64,
                &mut e as *mut u32 as u64,
                &mut s as *mut u32 as u64,
            ),
        ) != Some(0)
        {
            return Err("getresuid failed");
        }
        // Only the effective id moved; real and saved are untouched.
        if e != 0 {
            return Err("unprivileged setuid did not move the effective uid");
        }
        if s != 0 {
            return Err("unprivileged setuid clobbered the saved uid");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_setuid_unprivileged_restore_from_saved
);

fn smoke_abi_caps_getresuid_reports_a_distinct_saved_id() -> TestResult {
    with_setup(|| {
        // getresuid used to write the same value into all three slots
        // because no saved id existed. A set-uid program reads the third
        // slot to learn what it can still restore, so duplicating the
        // effective id there reports a reversible drop as permanent.
        set_caps(CAP_SETUID_BIT, CAP_SETUID_BIT);
        if call(Syscall::Setresuid.raw(), a2(0, 1000, 0)) != Some(0) {
            return Err("setresuid setup failed");
        }
        let (mut r, mut e, mut s) = (9u32, 9u32, 9u32);
        if call(
            Syscall::Getresuid.raw(),
            a2(
                &mut r as *mut u32 as u64,
                &mut e as *mut u32 as u64,
                &mut s as *mut u32 as u64,
            ),
        ) != Some(0)
        {
            return Err("getresuid failed");
        }
        match (r, e, s) {
            (0, 1000, 0) => Ok(()),
            (0, 1000, 1000) => Err("getresuid reported the effective uid as the saved uid"),
            _ => Err("getresuid did not report (real, effective, saved)"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_getresuid_reports_a_distinct_saved_id
);

fn smoke_abi_caps_setresuid_permutation_needs_no_capability() -> TestResult {
    with_setup(|| {
        // `ruid_new = ruid != -1 && !uid_eq(kruid, old->uid) &&
        //             !uid_eq(kruid, old->euid) && !uid_eq(kruid, old->suid);`
        // Only a GENUINELY NEW id needs CAP_SETUID; rearranging ids the
        // task already holds does not.
        set_caps(CAP_SETUID_BIT, CAP_SETUID_BIT);
        if call(Syscall::Setresuid.raw(), a2(0, 1000, 0)) != Some(0) {
            return Err("setresuid setup failed");
        }
        drop_all_caps();
        // Swap effective and saved — both ids are already held.
        match call(Syscall::Setresuid.raw(), a2(u32::MAX as u64, 0, 1000)) {
            Some(0) => {}
            Some(-1) => return Err("setresuid refused a permutation of ids already held"),
            _ => return Err("setresuid permutation: unexpected return"),
        }
        // But introducing a new id is -EPERM.
        match call(
            Syscall::Setresuid.raw(),
            a2(u32::MAX as u64, 4242, u32::MAX as u64),
        ) {
            Some(-1) => Ok(()),
            Some(0) => Err("setresuid introduced a new uid without CAP_SETUID"),
            _ => Err("setresuid with a new id: want -EPERM"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_setresuid_permutation_needs_no_capability
);

fn smoke_abi_caps_setgid_unprivileged_is_eperm() -> TestResult {
    with_setup(|| {
        // `else if (gid_eq(kgid, old->gid) || gid_eq(kgid, old->sgid)) ...
        //  else goto error;`
        drop_all_caps();
        match call(Syscall::SetGid.raw(), a0(4242)) {
            Some(-1) => Ok(()),
            Some(0) => Err("an unprivileged task changed its gid to an arbitrary id"),
            _ => Err("unprivileged setgid: want -EPERM"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_setgid_unprivileged_is_eperm);

fn smoke_abi_caps_setreuid_saved_is_a_source_for_euid_only() -> TestResult {
    with_setup(|| {
        // The permitted source sets DIFFER between setreuid's two
        // arguments: a new REAL uid may come from {uid, euid}; a new
        // EFFECTIVE uid may come from {uid, euid, suid}. So with
        // (uid=0, euid=1000, suid=0), setreuid(-1, 0) is allowed by the
        // saved id but setreuid(2000, -1) is not.
        set_caps(CAP_SETUID_BIT, CAP_SETUID_BIT);
        if call(Syscall::Setresuid.raw(), a2(1000, 1000, 0)) != Some(0) {
            return Err("setresuid setup failed");
        }
        drop_all_caps();
        // euid <- 0 is permitted: 0 is the saved uid.
        if call(Syscall::Setreuid.raw(), a1(u32::MAX as u64, 0)) != Some(0) {
            return Err("setreuid(-1, saved) was refused");
        }
        // ruid <- 2000 is not: it is none of uid/euid.
        match call(Syscall::Setreuid.raw(), a1(2000, u32::MAX as u64)) {
            Some(-1) => Ok(()),
            Some(0) => Err("setreuid took a real uid from outside {uid, euid}"),
            _ => Err("setreuid with an unrelated real uid: want -EPERM"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_setreuid_saved_is_a_source_for_euid_only
);

// ── CAP_SYS_ADMIN / CHROOT / TIME, and where each check SITS ─────────

fn smoke_abi_caps_sethostname_requires_sys_admin() -> TestResult {
    with_setup(|| {
        drop_all_caps();
        let name = b"host\0";
        match call(Syscall::SetHostname.raw(), a1(name.as_ptr() as u64, 4)) {
            Some(-1) => {}
            Some(0) => return Err("an unprivileged task set the hostname"),
            _ => return Err("unprivileged sethostname: want -EPERM"),
        }
        set_caps(CAP_SYS_ADMIN_BIT, CAP_SYS_ADMIN_BIT);
        match call(Syscall::SetHostname.raw(), a1(name.as_ptr() as u64, 4)) {
            Some(0) => Ok(()),
            _ => Err("sethostname with CAP_SYS_ADMIN should succeed"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_sethostname_requires_sys_admin);

fn smoke_abi_caps_vhangup_requires_sys_tty_config() -> TestResult {
    with_setup(|| {
        // Privileged task with default full capabilities succeeds -> 0.
        match call(Syscall::Vhangup.raw(), a0(0)) {
            Some(0) => {}
            _ => return Err("vhangup with default root capabilities should return 0"),
        }
        // Unprivileged task with all caps dropped fails with -EPERM (-1).
        drop_all_caps();
        match call(Syscall::Vhangup.raw(), a0(0)) {
            Some(-1) => {}
            Some(0) => return Err("unprivileged vhangup without CAP_SYS_TTY_CONFIG succeeded"),
            _ => return Err("unprivileged vhangup: want -EPERM"),
        }
        // Task with CAP_SYS_TTY_CONFIG specifically granted succeeds -> 0.
        set_caps(CAP_SYS_TTY_CONFIG_BIT, CAP_SYS_TTY_CONFIG_BIT);
        match call(Syscall::Vhangup.raw(), a0(0)) {
            Some(0) => Ok(()),
            _ => Err("vhangup with CAP_SYS_TTY_CONFIG should return 0"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_vhangup_requires_sys_tty_config
);

fn smoke_abi_caps_sethostname_eperm_precedes_einval_and_efault() -> TestResult {
    with_setup(|| {
        // `if (!ns_capable(...)) return -EPERM;` is the FIRST line of
        // SYSCALL_DEFINE2(sethostname) — before the length check and
        // before the copy. An unprivileged caller learns nothing about
        // whether its other arguments were also wrong.
        drop_all_caps();
        // Over-long length AND an unmapped buffer, together.
        match call(Syscall::SetHostname.raw(), a1(BAD_PTR, 1 << 20)) {
            Some(-1) => Ok(()),
            Some(-22) => Err("sethostname checked the length before the capability"),
            Some(-14) => Err("sethostname copied from the buffer before the capability check"),
            _ => Err("sethostname(bad len, bad ptr, no cap): want -EPERM"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_sethostname_eperm_precedes_einval_and_efault
);

fn smoke_abi_caps_settimeofday_eperm_comes_last() -> TestResult {
    with_setup(|| {
        // The mirror image of sethostname, and the reason each site had to
        // be placed individually rather than by rule: `security_settime64`
        // sits INSIDE do_sys_settimeofday64, after the wrapper's EFAULT and
        // after the value EINVAL. An unprivileged caller with a bad pointer
        // gets -EFAULT, not -EPERM.
        drop_all_caps();
        match call(Syscall::Settimeofday.raw(), a1(BAD_PTR, 0)) {
            Some(-14) => {}
            Some(-1) => return Err("settimeofday checked the capability before the pointer"),
            _ => return Err("settimeofday(bad ptr): want -EFAULT"),
        }
        // Valid pointer, invalid tv_usec → EINVAL still beats EPERM.
        let tv: [i64; 2] = [1, 2_000_000];
        match call(Syscall::Settimeofday.raw(), a1(tv.as_ptr() as u64, 0)) {
            Some(-22) => {}
            Some(-1) => return Err("settimeofday checked the capability before the value"),
            _ => return Err("settimeofday(bad tv_usec): want -EINVAL"),
        }
        // Everything valid, still unprivileged → EPERM.
        let good: [i64; 2] = [1, 0];
        match call(Syscall::Settimeofday.raw(), a1(good.as_ptr() as u64, 0)) {
            Some(-1) => Ok(()),
            Some(0) => Err("an unprivileged task set the wall clock"),
            _ => Err("unprivileged settimeofday: want -EPERM"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_settimeofday_eperm_comes_last);

fn smoke_abi_caps_clock_settime_requires_sys_time() -> TestResult {
    with_setup(|| {
        let ts: [i64; 2] = [1, 0];
        drop_all_caps();
        match call(Syscall::ClockSetTime.raw(), a1(0, ts.as_ptr() as u64)) {
            Some(-1) => {}
            Some(0) => return Err("an unprivileged task set CLOCK_REALTIME"),
            _ => return Err("unprivileged clock_settime: want -EPERM"),
        }
        set_caps(CAP_SYS_TIME_BIT, CAP_SYS_TIME_BIT);
        match call(Syscall::ClockSetTime.raw(), a1(0, ts.as_ptr() as u64)) {
            Some(0) => Ok(()),
            _ => Err("clock_settime with CAP_SYS_TIME should succeed"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_clock_settime_requires_sys_time
);

/// `timekeeping_validate_timex`: **any** non-zero `modes` needs CAP_SYS_TIME,
/// so an unprivileged `adjtimex` is a read-only query and nothing else. The
/// exception is `ADJ_OFFSET_SS_READ` — `ADJ_ADJTIME | ADJ_OFFSET_READONLY |
/// ADJ_OFFSET`, which only reads the pending `adjtime(3)` offset back.
///
/// This had no capability check at all: an unprivileged
/// `adjtimex({ modes: ADJ_SETOFFSET })` stepped nothing but answered TIME_OK,
/// so a time daemon believed it had disciplined the clock.
fn smoke_abi_caps_adjtimex_requires_sys_time() -> TestResult {
    with_setup(|| {
        // `struct __kernel_timex` is 208 bytes; word 0 is `modes`.
        const TX_WORDS: usize = 26;
        const ADJ_FREQUENCY: u64 = 0x0002;
        const ADJ_SETOFFSET: u64 = 0x0100;
        const ADJ_OFFSET_SS_READ: u64 = 0xa001;
        drop_all_caps();

        // A read-only query is unprivileged — it must not be refused.
        let mut tx = [0u64; TX_WORDS];
        match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v >= 0 => {}
            _ => return Err("an unprivileged adjtimex query should still report the state"),
        }
        // So is reading the pending adjtime(3) offset.
        let mut tx = [0u64; TX_WORDS];
        tx[0] = ADJ_OFFSET_SS_READ;
        match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v >= 0 => {}
            _ => return Err("ADJ_OFFSET_SS_READ is read-only and needs no capability"),
        }
        // Anything that writes state does not.
        for modes in [ADJ_FREQUENCY, ADJ_SETOFFSET] {
            let mut tx = [0u64; TX_WORDS];
            tx[0] = modes;
            match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
                Some(-1) => {}
                Some(v) if v >= 0 => return Err("an unprivileged task disciplined the clock"),
                _ => return Err("unprivileged adjtimex with modes: want -EPERM"),
            }
        }
        // clock_adjtime enforces the same check behind the clock lookup.
        let mut tx = [0u64; TX_WORDS];
        tx[0] = ADJ_FREQUENCY;
        match call(Syscall::ClockAdjtime.raw(), a1(0, tx.as_mut_ptr() as u64)) {
            Some(-1) => {}
            _ => return Err("unprivileged clock_adjtime with modes: want -EPERM"),
        }

        set_caps(CAP_SYS_TIME_BIT, CAP_SYS_TIME_BIT);
        let mut tx = [0u64; TX_WORDS];
        tx[0] = ADJ_FREQUENCY;
        match call(Syscall::Adjtimex.raw(), a0(tx.as_mut_ptr() as u64)) {
            Some(v) if v >= 0 => Ok(()),
            _ => Err("adjtimex with CAP_SYS_TIME should be allowed to set the frequency"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_adjtimex_requires_sys_time);

/// `kernel/reboot.c::SYSCALL_DEFINE4(reboot)` checks
/// `ns_capable(pid_ns->user_ns, CAP_SYS_BOOT)` BEFORE the magic pair, so an
/// unprivileged caller is -EPERM even when its arguments are garbage.
///
/// There was no check at all here: any task could power the machine off.
fn smoke_abi_caps_reboot_requires_sys_boot() -> TestResult {
    with_setup(|| {
        const MAGIC1: u64 = 0xfee1_dead;
        const MAGIC2: u64 = 672_274_793;
        const CMD_CAD_OFF: u64 = 0;
        drop_all_caps();
        // Garbage magics: the capability answer comes first.
        match call(Syscall::Reboot.raw(), a2(0xdead, 0x1111, 0)) {
            Some(-1) => {}
            Some(-22) => return Err("reboot checked the magic before the capability"),
            _ => return Err("unprivileged reboot: want -EPERM"),
        }
        // A real command fares no better.
        match call(Syscall::Reboot.raw(), a2(MAGIC1, MAGIC2, CMD_CAD_OFF)) {
            Some(-1) => {}
            Some(0) => return Err("an unprivileged task reached the reboot path"),
            _ => return Err("unprivileged reboot(CAD_OFF): want -EPERM"),
        }
        set_caps(CAP_SYS_BOOT_BIT, CAP_SYS_BOOT_BIT);
        // CAD_OFF is the one command that is an accepted no-op, so it is the
        // only arm a test may take with the capability in hand — the others
        // would restart or power off the machine mid-suite.
        match call(Syscall::Reboot.raw(), a2(MAGIC1, MAGIC2, CMD_CAD_OFF)) {
            Some(0) => Ok(()),
            _ => Err("reboot(CAD_OFF) with CAP_SYS_BOOT should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_reboot_requires_sys_boot);

fn smoke_abi_caps_chroot_enoent_still_precedes_eperm() -> TestResult {
    with_setup(|| {
        // `error = -EPERM; if (!ns_capable(current_user_ns(),
        //  CAP_SYS_CHROOT)) goto dput_and_out;` runs AFTER filename_lookup,
        // so a path that does not exist is -ENOENT even for an
        // unprivileged caller. Hoisting the capability check to the top of
        // the handler would leak less than Linux does — and diverge from
        // it, breaking a program that tells the two apart.
        // The probe is the EMPTY path, whose -ENOENT arm (`getname()`
        // rejects "" with -ENOENT) is the one NARF actually reaches before
        // the capability check.
        //
        // A non-existent path like "/definitely-not-here" does NOT work as
        // the probe here, and the reason is a pre-existing gap rather than
        // anything to do with capabilities: NARF's existence test is
        // `resolve_absolute(...).unwrap_or(false)`, which asks whether a
        // filesystem COVERS the path, not whether the entry exists. With
        // "/" mounted, every absolute path is covered — the LINUX-GAP
        // already recorded in sys_chroot.rs.
        drop_all_caps();
        let path = b"\0";
        match call(Syscall::Chroot.raw(), a0(path.as_ptr() as u64)) {
            Some(-2) => Ok(()),
            Some(-1) => Err("chroot checked the capability before resolving the path"),
            _ => Err("chroot on an empty path: want -ENOENT"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_chroot_enoent_still_precedes_eperm
);

fn smoke_abi_caps_chroot_requires_sys_chroot() -> TestResult {
    with_setup(|| {
        // Past the lookup, on a path that DOES resolve, the capability is
        // what decides.
        let root = b"/\0";
        drop_all_caps();
        match call(Syscall::Chroot.raw(), a0(root.as_ptr() as u64)) {
            Some(-1) => {}
            Some(0) => return Err("an unprivileged task called chroot"),
            _ => return Err("unprivileged chroot on an existing dir: want -EPERM"),
        }
        set_caps(CAP_SYS_CHROOT_BIT, CAP_SYS_CHROOT_BIT);
        match call(Syscall::Chroot.raw(), a0(root.as_ptr() as u64)) {
            Some(0) => Ok(()),
            _ => Err("chroot(\"/\") with CAP_SYS_CHROOT should succeed"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_chroot_requires_sys_chroot);

fn smoke_abi_caps_fork_inherits_the_credential() -> TestResult {
    with_setup(|| {
        // `kernel/fork.c` copies the parent's struct cred wholesale;
        // capabilities are transformed at EXECVE, not at fork. A child
        // that did not inherit a dropped set would undo the drop.
        set_caps(CAP_SETGID_BIT, CAP_SETGID_BIT);
        const CHILD: u64 = 0xCA9F;
        crate::handlers::cred_fork(FAKE_TASK, CHILD);
        if !crate::handlers::__test_task_capable(CHILD, 6) {
            return Err("fork child did not inherit CAP_SETGID");
        }
        if crate::handlers::__test_task_capable(CHILD, 7) {
            return Err("fork child gained CAP_SETUID its parent did not hold");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_fork_inherits_the_credential);

// ─────────────────────────────────────────────────────────────────────
// The remaining permission gates, now that capable() exists.
//
// These were the LINUX-GAP notes that said the check "is not modelled" —
// true only because there was no credential to consult. Each is placed
// where Linux places it, which differs per call.
// ─────────────────────────────────────────────────────────────────────

const CAP_SYS_NICE_BIT: u64 = 1 << 23;

fn smoke_abi_caps_mount_requires_sys_admin() -> TestResult {
    with_setup(|| {
        // `path_mount`: `if (!may_mount()) return -EPERM;` where may_mount
        // is ns_capable(mnt_ns->user_ns, CAP_SYS_ADMIN).
        let src = b"none\0";
        let tgt = b"/mnt\0";
        let fst = b"tmpfs\0";
        drop_all_caps();
        match call(
            Syscall::Mount.raw(),
            a4(
                src.as_ptr() as u64,
                tgt.as_ptr() as u64,
                fst.as_ptr() as u64,
                0,
                0,
            ),
        ) {
            Some(-1) => Ok(()),
            Some(0) => Err("an unprivileged task mounted a filesystem"),
            _ => Err("unprivileged mount: want -EPERM"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_mount_requires_sys_admin);

fn smoke_abi_caps_mount_efault_precedes_eperm() -> TestResult {
    with_setup(|| {
        // `may_mount()` sits inside path_mount, AFTER the four
        // copy_mount_string calls in the syscall wrapper. So an
        // unprivileged caller with a faulting pointer still gets -EFAULT.
        drop_all_caps();
        let tgt = b"/mnt\0";
        let fst = b"tmpfs\0";
        match call(
            Syscall::Mount.raw(),
            a4(0, tgt.as_ptr() as u64, fst.as_ptr() as u64, 0, BAD_PTR),
        ) {
            Some(-14) => Ok(()),
            Some(-1) => Err("mount checked the capability before copying its strings"),
            _ => Err("mount(bad data ptr, no cap): want -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_mount_efault_precedes_eperm);

/// `unshare(CLONE_NEWUSER)` rebinds the caller's credentials to the new
/// namespace with a FULL capability set
/// (`kernel/user_namespace.c::set_cred_user_ns`):
///
///     cred->cap_permitted = CAP_FULL_SET;
///     cred->cap_effective = CAP_FULL_SET;
///     cred->cap_bset      = CAP_FULL_SET;
///
/// above the comment "Start with the same capabilities as init but useless
/// for doing anything as the capabilities are bound to the new user
/// namespace". `ksys_unshare` builds that credential BEFORE
/// `unshare_nsproxy_namespaces` tests CAP_SYS_ADMIN, and that test reads
/// `user_ns = new_cred ? new_cred->user_ns : current_user_ns()` — so the
/// combined call authorises itself.
///
/// This is the whole of rootless containers, and NARF refused it: the
/// capability test ran first, against the old unprivileged credentials.
///
/// The last arm is the one that makes the grant safe rather than a hole. A
/// full capability set that also worked on the HOST would be an escalation
/// available to any process, since creating a user namespace needs no
/// privilege at all.
#[cfg(feature = "container")]
fn smoke_abi_caps_newuser_grants_authority_only_inside_the_namespace() -> TestResult {
    with_setup(|| {
        const CLONE_NEWUTS: u64 = 0x0400_0000;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        drop_all_caps();

        // Control: on its own, CLONE_NEWUTS needs CAP_SYS_ADMIN and the
        // caller has none.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUTS)) != Some(-1) {
            return Err("unprivileged unshare(CLONE_NEWUTS) should be -EPERM");
        }
        // Combined, the user namespace is created first and authorises the
        // rest. Same caller, same (absent) host privilege.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER | CLONE_NEWUTS)) != Some(0) {
            return Err("unshare(CLONE_NEWUSER|CLONE_NEWUTS) was refused");
        }
        // Authority INSIDE: naming its own UTS namespace is now permitted.
        let name = b"narf-container";
        if call(
            Syscall::SetHostname.raw(),
            a1(name.as_ptr() as u64, name.len() as u64),
        ) != Some(0)
        {
            return Err("owner could not name its own UTS namespace");
        }
        // Authority OUTSIDE: the host clock is governed by the initial user
        // namespace, which this task can never reach. `capable()` walking to
        // the initial namespace returns -EPERM before ever reading the
        // effective set, so the full set granted above buys nothing here.
        let mut tv = [0u8; 16];
        tv[..8].copy_from_slice(&1_700_000_000i64.to_ne_bytes());
        if call(Syscall::Settimeofday.raw(), a1(tv.as_ptr() as u64, 0)) != Some(-1) {
            return Err("namespace-bound capabilities reached the host clock");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_newuser_grants_authority_only_inside_the_namespace
);

/// An unprivileged user may map only its own host uid into a newly-created
/// user namespace. In particular, it must not map namespace uid 0 to host uid
/// 0. Linux enforces this in `kernel/user_namespace.c::new_idmap_permitted`.
#[cfg(feature = "container")]
fn smoke_abi_userns_unprivileged_uid_map_cannot_claim_host_root() -> TestResult {
    with_setup(|| {
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        narf_filesystem::procfs::install_ns_proc_hooks(
            crate::handlers::proc_ns_readlink,
            crate::handlers::proc_ns_mountinfo,
            crate::handlers::proc_ns_idmap_open,
            crate::handlers::proc_ns_idmap_owners,
        );
        let base = alloc::format!("/proc_userns_{}", FAKE_TASK);
        let auth = bootstrap_mount_authority();
        let mount = registry()
            .mount(&auth, &base, narf_filesystem::procfs::ProcFs)
            .map_err(|_| "user namespace procfs mount failed")?;
        let result = (|| {
            let write_proc = |file: &str, bytes: &[u8]| -> Option<i64> {
                let path = alloc::format!("{}/{}/{}\0", base, FAKE_TASK, file);
                let fd = call_open(path.as_ptr() as u64, 1)?;
                if fd < 0 {
                    return Some(fd);
                }
                let wrote = call(
                    Syscall::Write.raw(),
                    a2(fd as u64, bytes.as_ptr() as u64, bytes.len() as u64),
                );
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
                wrote
            };

            // Drop privilege, create the child namespace, and go through
            // path lookup -> procfs FileOps -> userspace authorization.
            if call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0)
                || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
            {
                return Err("could not drop the test task to host uid/gid 1000");
            }
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
                return Err("unprivileged unshare(CLONE_NEWUSER) failed");
            }
            match write_proc("uid_map", b"0 0 1\n") {
                Some(-1) => (), // EPERM
                Some(6) => return Err("uid_map write accepted the six-byte host-root map"),
                Some(-13) => return Err("uid_map open was denied with EACCES"),
                Some(_) => return Err("unprivileged caller mapped namespace root to host root"),
                None => return Err("uid_map procfs write returned a non-Ok syscall status"),
            }

            // A rejected write must not consume the one-shot map slot.
            if write_proc("uid_map", b"0 1000 1\n") != Some(9) {
                return Err("unprivileged caller could not map its own host uid");
            }
            if crate::namespaces::current_user_ns(FAKE_TASK).translate_uid_to_host(0) != 1000 {
                return Err("uid_map did not normalize the permitted host uid");
            }
            let mut rendered = [0u8; 32];
            let path = alloc::format!("{}/{}/uid_map\0", base, FAKE_TASK);
            let fd = call_open(path.as_ptr() as u64, 0).ok_or("uid_map open returned no result")?;
            if fd < 0 {
                return Err("uid_map could not be reopened for reading");
            }
            let n = call(
                Syscall::Read.raw(),
                a2(
                    fd as u64,
                    rendered.as_mut_ptr() as u64,
                    rendered.len() as u64,
                ),
            )
            .ok_or("uid_map read returned a non-Ok syscall status")?;
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            if n < 0 || n as usize > rendered.len() {
                return Err("uid_map read returned an invalid length");
            }
            let text = core::str::from_utf8(&rendered[..n as usize])
                .map_err(|_| "uid_map procfs read was not UTF-8")?;
            if text.split_whitespace().collect::<alloc::vec::Vec<_>>() != ["0", "1000", "1"] {
                return Err("uid_map procfs read did not expose the installed mapping");
            }
            if write_proc("uid_map", b"1 1000 1\n") != Some(-1) {
                return Err("uid_map was writable more than once");
            }
            if write_proc("setgroups", b"deny\n") != Some(5) {
                return Err("could not disable setgroups before writing gid_map");
            }
            if write_proc("gid_map", b"0 1000 1\n") != Some(9) {
                return Err("unprivileged caller could not map its own host gid");
            }
            let ns = crate::namespaces::current_user_ns(FAKE_TASK);
            if ns.translate_gid_to_host(0) != 1000 || ns.may_setgroups() {
                return Err("gid_map or setgroups state was not committed correctly");
            }
            if call(Syscall::Setgroups.raw(), a1(0, 0)) != Some(-1) {
                return Err("setgroups succeeded after the namespace permanently denied it");
            }
            if write_proc("setgroups", b"allow\n") != Some(-1) {
                return Err("setgroups was re-enabled after deny");
            }
            Ok(())
        })();
        let _ = registry().unmount(&mount, &base);
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/userns",
    smoke_abi_userns_unprivileged_uid_map_cannot_claim_host_root
);

/// Linux `may_setgroups()` requires both CAP_SETGID in the current user
/// namespace and an installed gid_map with setgroups still enabled.
#[cfg(feature = "container")]
fn smoke_abi_userns_setgroups_waits_for_a_gid_map() -> TestResult {
    with_setup(|| {
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        if call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0)
            || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
        {
            return Err("could not drop the test task to host uid/gid 1000");
        }
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
            return Err("unprivileged unshare(CLONE_NEWUSER) failed");
        }
        match call(Syscall::Setgroups.raw(), a1(0, 0)) {
            Some(-1) => Ok(()), // EPERM
            Some(0) => Err("setgroups(0, NULL) succeeded before gid_map setup"),
            _ => Err("setgroups before gid_map returned no syscall result"),
        }
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/userns",
    smoke_abi_userns_setgroups_waits_for_a_gid_map
);

/// `fs/namespace.c::may_mount` gates mount(2) on the MOUNT namespace's owner:
///
///     return ns_capable(current->nsproxy->mnt_ns->user_ns, CAP_SYS_ADMIN);
///
/// So the two arms below differ only in whether the caller unshared a mount
/// namespace, and they must differ in outcome. A container that unshared one
/// owns it and may mount inside it; a task that unshared only a USER
/// namespace is still using the host's mount namespace, whose owner is the
/// initial user namespace, and may not.
///
/// Asking the host question for both — what `capable()` does — gets one of
/// them wrong whichever way the caller's credentials happen to fall.
#[cfg(feature = "container")]
fn smoke_abi_caps_mount_follows_the_mount_namespace_owner() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        let tgt = b"/mnt\0";
        let fst = b"tmpfs\0";
        let src = b"none\0";

        // Arm 1: a user namespace only. The host mount namespace is out of
        // reach, so mount is -EPERM.
        drop_all_caps();
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
            return Err("unshare(CLONE_NEWUSER) failed");
        }
        if call(
            Syscall::Mount.raw(),
            a4(
                src.as_ptr() as u64,
                tgt.as_ptr() as u64,
                fst.as_ptr() as u64,
                0,
                0,
            ),
        ) != Some(-1)
        {
            return Err("a user namespace alone allowed a host mount");
        }

        // Arm 2: unshare the mount namespace too. The caller now owns it, so
        // the capability gate passes — whatever the mount itself then does,
        // it must not be -EPERM.
        if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
            return Err("unshare(CLONE_NEWNS) was refused inside a user namespace");
        }
        match call(
            Syscall::Mount.raw(),
            a4(
                src.as_ptr() as u64,
                tgt.as_ptr() as u64,
                fst.as_ptr() as u64,
                0,
                0,
            ),
        ) {
            Some(-1) => Err("owner of a mount namespace was refused a mount inside it"),
            Some(_) => Ok(()),
            None => Err("mount inside a private namespace returned InvalidOp"),
        }
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_mount_follows_the_mount_namespace_owner
);

/// Fork-shaped `clone(flags | SIGCHLD)` issued by the harness task. On
/// success returns the child's TaskId: the child is published but never
/// polled, so a case can inspect its namespaces and issue syscalls AS it via
/// [`set_task`]. Release it with [`release_clone_child`]. On failure returns
/// the clone's Linux return value.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn clone_child(flags: u64) -> Result<u64, i64> {
    const SIGCHLD: u64 = 17;
    match call(Syscall::Clone.raw(), a1(flags | SIGCHLD, 0)) {
        Some(pid) if pid > 0 => {
            Ok(crate::handlers::pid_to_task_raw(pid as u64).unwrap_or(pid as u64))
        }
        Some(ret) => Err(ret),
        None => Err(i64::MIN),
    }
}

/// `copy_cgroup_ns`: without CLONE_NEWCGROUP the child is in its parent's
/// cgroup namespace. The namespaces are kept by process id, which in a real
/// process is not the scheduler's id for its task.
#[cfg(all(feature = "container", feature = "cgroup", target_arch = "x86_64"))]
fn smoke_abi_cgroup_namespace_is_inherited_by_a_child() -> TestResult {
    use narf_filesystem::cgroupfs::{cgroup_namespace_of, install_cgroup_namespace};
    const CLONE_NEWCGROUP: u64 = 0x0200_0000;
    const PARENT_PID: u64 = FAKE_TASK + 9;
    with_setup(|| {
        install_test_address_space()?;
        narf_scheduler::__reset_queues_for_test();
        let before = cgroup_namespace_of(PARENT_PID);
        crate::handlers::register_task_to_pid(FAKE_TASK, PARENT_PID);
        let result = (|| {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWCGROUP)) != Some(0) {
                return Err("unshare(CLONE_NEWCGROUP) failed");
            }
            let own = cgroup_namespace_of(PARENT_PID);
            if own.id() == before.id() {
                return Err("unshare(CLONE_NEWCGROUP) is not kept by the process id");
            }
            let child = clone_child(0).map_err(|_| "clone failed")?;
            let child_pid = crate::handlers::task_to_pid_raw(child).unwrap_or(child);
            let inherited = cgroup_namespace_of(child_pid);
            install_cgroup_namespace(child_pid, before.clone());
            release_clone_child(child);
            if inherited.id() != own.id() {
                return Err("a child is not in the cgroup namespace of its parent");
            }
            Ok(())
        })();
        install_cgroup_namespace(PARENT_PID, before);
        crate::handlers::register_task_to_pid(FAKE_TASK, FAKE_TASK);
        result
    })
}
#[cfg(all(feature = "container", feature = "cgroup", target_arch = "x86_64"))]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_cgroup_namespace_is_inherited_by_a_child
);

/// Drop the synthetic child [`clone_child`] made and switch back to the
/// harness task. Namespace, credential and mount tables are reset by the
/// harness teardown.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn release_clone_child(child: u64) {
    set_task(FAKE_TASK);
    let _ = crate::task::release_task(child);
    narf_scheduler::__reset_queues_for_test();
}

/// `kernel/fork.c::copy_process` runs `copy_creds` — which, for
/// CLONE_NEWUSER, creates the user namespace and binds the child's new
/// credential to it (`create_user_ns` → `set_cred_user_ns`) — BEFORE
/// `copy_namespaces`, and `copy_namespaces` hands that credential's namespace
/// to every constructor:
///
///     struct user_namespace *user_ns = task_cred_xxx(tsk, user_ns);
///     ...
///     new_ns = create_new_namespaces(flags, tsk, user_ns, tsk->fs);
///
/// so `copy_mnt_ns` records `new_ns->user_ns = get_user_ns(user_ns)`: the
/// mount namespace a `clone(CLONE_NEWUSER | CLONE_NEWNS)` child gets belongs
/// to the child's own user namespace, and `may_mount`
/// (`ns_capable(current->nsproxy->mnt_ns->user_ns, CAP_SYS_ADMIN)`) passes
/// for it.
///
/// This is bubblewrap's container setup verbatim: one raw clone creating
/// both, then `mount(NULL, "/", NULL, MS_SILENT | MS_SLAVE | MS_REC, NULL)`
/// in the child. Steam's runtime check runs exactly that and reported
/// "Failed to make / slave: Operation not permitted" when the child's mount
/// namespace was stamped with the PARENT's user namespace instead.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn smoke_abi_userns_clone_newuser_newns_child_may_mount() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const MS_REC: u64 = 0x4000;
        const MS_SILENT: u64 = 0x8000;
        const MS_SLAVE: u64 = 1 << 19;
        const TARGET: &str = "/abi-userns-clone-mnt";

        install_test_address_space()?;
        narf_scheduler::__reset_queues_for_test();
        // The mount point must exist in the table the child's namespace is
        // copied from, so create it before the clone takes that copy.
        narf_filesystem::__test_ensure_mount_target(TARGET);
        // An ordinary desktop user: no host privilege at all.
        if call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0)
            || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
        {
            return Err("could not drop the test task to host uid/gid 1000");
        }
        drop_all_caps();

        let child = match clone_child(CLONE_NEWUSER | CLONE_NEWNS) {
            Ok(child) => child,
            Err(_) => return Err("unprivileged clone(CLONE_NEWUSER|CLONE_NEWNS) failed"),
        };
        let result = (|| {
            let user_ns = crate::namespaces::user_ns_of(child)
                .ok_or("clone(CLONE_NEWUSER) child has no user namespace")?;
            let mnt_ns = crate::handlers::mount_namespace_of(child)
                .ok_or("clone(CLONE_NEWNS) child has no private mount namespace")?;
            if mnt_ns.owner().map(|owner| owner.ns_id()) != Some(user_ns.id()) {
                return Err("child's mount namespace is not owned by its new user namespace");
            }

            set_task(child);
            let root = b"/\0";
            match call(
                Syscall::Mount.raw(),
                a4(0, root.as_ptr() as u64, 0, MS_SILENT | MS_SLAVE | MS_REC, 0),
            ) {
                Some(0) => {}
                Some(-1) => return Err("bwrap's make-rslave of / was EPERM in the child"),
                _ => return Err("make-rslave of / in the child failed"),
            }
            let target = b"/abi-userns-clone-mnt\0";
            let fstype = b"tmpfs\0";
            let source = b"tmpfs\0";
            match call(
                Syscall::Mount.raw(),
                a4(
                    source.as_ptr() as u64,
                    target.as_ptr() as u64,
                    fstype.as_ptr() as u64,
                    0,
                    0,
                ),
            ) {
                Some(0) => {}
                Some(-1) => return Err("tmpfs mount in the child's own mount namespace was EPERM"),
                _ => return Err("tmpfs mount in the child's own mount namespace failed"),
            }
            // The mount landed in the child's namespace, not the host's.
            if mnt_ns.mount_id_at(TARGET).is_none() {
                return Err("the child's tmpfs is missing from its own mount namespace");
            }
            if narf_filesystem::registry()
                .list()
                .iter()
                .any(|mount| mount == TARGET)
            {
                return Err("the child's tmpfs leaked into the host mount namespace");
            }
            Ok(())
        })();
        release_clone_child(child);
        result
    })
}
#[cfg(all(feature = "container", target_arch = "x86_64"))]
kernel_test_in!(
    "syscall_abi/userns-clone",
    smoke_abi_userns_clone_newuser_newns_child_may_mount
);

/// Every namespace a single `clone()` creates alongside CLONE_NEWUSER is
/// owned by the NEW user namespace: `create_new_namespaces` passes one
/// `user_ns` — the child credential's — to `copy_mnt_ns`, `copy_utsname`,
/// `copy_ipcs`, `copy_pid_ns`, `copy_cgroup_ns` and `copy_net_ns` alike.
/// The owner is what every later `ns_capable(ns->user_ns, …)` test and
/// `setns` measures against, and what `NS_GET_USERNS`/`listns` report.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn smoke_abi_userns_clone_newuser_owns_every_new_namespace() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const CLONE_NEWCGROUP: u64 = 0x0200_0000;
        const CLONE_NEWUTS: u64 = 0x0400_0000;
        const CLONE_NEWIPC: u64 = 0x0800_0000;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const CLONE_NEWPID: u64 = 0x2000_0000;
        const CLONE_NEWNET: u64 = 0x4000_0000;
        let flags = CLONE_NEWUSER
            | CLONE_NEWNS
            | CLONE_NEWUTS
            | CLONE_NEWIPC
            | CLONE_NEWPID
            | CLONE_NEWNET
            | CLONE_NEWCGROUP;

        install_test_address_space()?;
        narf_scheduler::__reset_queues_for_test();
        if call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0)
            || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
        {
            return Err("could not drop the test task to host uid/gid 1000");
        }
        drop_all_caps();

        let child = match clone_child(flags) {
            Ok(child) => child,
            Err(_) => return Err("unprivileged clone(CLONE_NEWUSER|every namespace) failed"),
        };
        let result = (|| {
            let owner = crate::namespaces::user_ns_of(child)
                .ok_or("clone(CLONE_NEWUSER) child has no user namespace")?
                .id();
            let mnt = crate::handlers::mount_namespace_of(child)
                .ok_or("child has no private mount namespace")?;
            if mnt.owner().map(|o| o.ns_id()) != Some(owner) {
                return Err("CLONE_NEWNS namespace is not owned by the new user namespace");
            }
            let uts = crate::namespaces::uts_ns_of(child).ok_or("child has no UTS namespace")?;
            if uts.owner_user_ns().id() != owner {
                return Err("CLONE_NEWUTS namespace is not owned by the new user namespace");
            }
            let ipc = crate::namespaces::ipc_ns_of(child).ok_or("child has no IPC namespace")?;
            if ipc.owner_user_ns().id() != owner {
                return Err("CLONE_NEWIPC namespace is not owned by the new user namespace");
            }
            let net = crate::namespaces::net_ns_of(child).ok_or("child has no net namespace")?;
            if net.owner_user_ns().id() != owner {
                return Err("CLONE_NEWNET namespace is not owned by the new user namespace");
            }
            let pid = crate::pid_ns::ns_of(child).ok_or("child has no PID namespace")?;
            if pid.owner_user_ns().id() != owner {
                return Err("CLONE_NEWPID namespace is not owned by the new user namespace");
            }
            #[cfg(feature = "cgroup")]
            {
                let outer = crate::handlers::task_to_pid_raw(child).unwrap_or(child);
                let cgroup = narf_filesystem::cgroupfs::cgroup_namespace_of(outer);
                if cgroup.owner().map(|o| o.ns_id()) != Some(owner) {
                    return Err("CLONE_NEWCGROUP namespace is not owned by the new user namespace");
                }
            }
            Ok(())
        })();
        release_clone_child(child);
        result
    })
}
#[cfg(all(feature = "container", target_arch = "x86_64"))]
kernel_test_in!(
    "syscall_abi/userns-clone",
    smoke_abi_userns_clone_newuser_owns_every_new_namespace
);

/// The `unshare(2)` twin of the clone case above: `ksys_unshare` runs
/// `unshare_userns` first and hands the new credential to
/// `unshare_nsproxy_namespaces`, whose `user_ns = new_cred ?
/// new_cred->user_ns : current_user_ns()` owns everything it creates.
#[cfg(feature = "container")]
fn smoke_abi_userns_unshare_newuser_owns_every_new_namespace() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const CLONE_NEWCGROUP: u64 = 0x0200_0000;
        const CLONE_NEWUTS: u64 = 0x0400_0000;
        const CLONE_NEWIPC: u64 = 0x0800_0000;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const CLONE_NEWNET: u64 = 0x4000_0000;
        let flags = CLONE_NEWUSER
            | CLONE_NEWNS
            | CLONE_NEWUTS
            | CLONE_NEWIPC
            | CLONE_NEWNET
            | CLONE_NEWCGROUP;

        if call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0)
            || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
        {
            return Err("could not drop the test task to host uid/gid 1000");
        }
        drop_all_caps();
        if call(Syscall::Unshare.raw(), a0(flags)) != Some(0) {
            return Err("unprivileged unshare(CLONE_NEWUSER|every namespace) failed");
        }
        let owner = crate::namespaces::user_ns_of(FAKE_TASK)
            .ok_or("unshare(CLONE_NEWUSER) left no user namespace")?
            .id();
        let mnt = crate::handlers::mount_namespace_of(FAKE_TASK)
            .ok_or("unshare(CLONE_NEWNS) left no private mount namespace")?;
        if mnt.owner().map(|o| o.ns_id()) != Some(owner) {
            return Err("CLONE_NEWNS namespace is not owned by the new user namespace");
        }
        let uts = crate::namespaces::uts_ns_of(FAKE_TASK).ok_or("no UTS namespace")?;
        if uts.owner_user_ns().id() != owner {
            return Err("CLONE_NEWUTS namespace is not owned by the new user namespace");
        }
        let ipc = crate::namespaces::ipc_ns_of(FAKE_TASK).ok_or("no IPC namespace")?;
        if ipc.owner_user_ns().id() != owner {
            return Err("CLONE_NEWIPC namespace is not owned by the new user namespace");
        }
        let net = crate::namespaces::net_ns_of(FAKE_TASK).ok_or("no net namespace")?;
        if net.owner_user_ns().id() != owner {
            return Err("CLONE_NEWNET namespace is not owned by the new user namespace");
        }
        #[cfg(feature = "cgroup")]
        {
            let cgroup = narf_filesystem::cgroupfs::cgroup_namespace_of(FAKE_TASK);
            if cgroup.owner().map(|o| o.ns_id()) != Some(owner) {
                return Err("CLONE_NEWCGROUP namespace is not owned by the new user namespace");
            }
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/userns-clone",
    smoke_abi_userns_unshare_newuser_owns_every_new_namespace
);

/// `fs/namespace.c::path_pivot_root` attaches the old root mount at put_old
/// WITH every mount below it — `attach_mnt(root_mnt, old_mnt, old_mp)`
/// moves the whole `root_mnt` tree — after `umount_mnt(new_mnt)` took the
/// new root's own subtree out of it. So right after
/// `pivot_root("/tmp", "oldroot")` the old root's `/proc` is procfs at
/// `/oldroot/proc`, and the new root's tmpfs is no longer under the old
/// root's `/tmp`.
///
/// This replays the probe of bubblewrap's first steps (make / rslave, a
/// tmpfs on /tmp, newroot + oldroot, pivot_root, chdir /). NARF attached the
/// root filesystem alone, so `/oldroot/proc` was an empty directory:
/// Steam's srt-bwrap died on `readlink(/oldroot/proc/self/fd/N)` ENOENT
/// ("Can't bind mount /oldroot/ on /newroot/"), and bwrap 0.13 on its bind
/// of `oldroot/proc`.
#[cfg(feature = "container")]
fn smoke_abi_userns_pivot_root_keeps_the_old_roots_mounts() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const MS_NOSUID: u64 = 0x2;
        const MS_NODEV: u64 = 0x4;
        const MS_BIND: u64 = 0x1000;
        const MS_REC: u64 = 0x4000;
        const MS_SLAVE: u64 = 1 << 19;
        const O_PATH: u64 = 0o10_000_000;
        const ENOENT: i64 = -2;
        let saved_fd_path = narf_filesystem::procfs::__test_fd_path_hook_snapshot();
        narf_filesystem::procfs::__test_fd_path_hook_restore(crate::handlers::fd_path_of as usize);
        let result = (|| {
            if !registry().list().iter().any(|mount| mount == "/proc") {
                return Err("/proc is not mounted in the test image");
            }
            narf_filesystem::__test_ensure_mount_target("/tmp");
            if call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0)
                || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
            {
                return Err("could not drop the test task to host uid/gid 1000");
            }
            drop_all_caps();
            let zero = |num: u32, args: SyscallArgs| call(num, args) == Some(0);
            if !zero(Syscall::Unshare.raw(), a0(CLONE_NEWUSER | CLONE_NEWNS))
                || !zero(
                    Syscall::Mount.raw(),
                    a4(0, c"/".as_ptr() as u64, 0, MS_SLAVE | MS_REC, 0),
                )
                || !zero(
                    Syscall::Mount.raw(),
                    a4(
                        c"tmpfs".as_ptr() as u64,
                        c"/tmp".as_ptr() as u64,
                        c"tmpfs".as_ptr() as u64,
                        MS_NOSUID | MS_NODEV,
                        0,
                    ),
                )
                || !zero(Syscall::Chdir.raw(), a0(c"/tmp".as_ptr() as u64))
                || !zero(Syscall::Mkdir.raw(), a1(c"newroot".as_ptr() as u64, 0o755))
                || !zero(Syscall::Mkdir.raw(), a1(c"oldroot".as_ptr() as u64, 0o755))
            {
                return Err("the user + mount namespace with a tmpfs on /tmp was not set up");
            }
            if !zero(
                Syscall::PivotRoot.raw(),
                a1(c"/tmp".as_ptr() as u64, c"oldroot".as_ptr() as u64),
            ) || !zero(Syscall::Chdir.raw(), a0(c"/".as_ptr() as u64))
            {
                return Err("pivot_root(/tmp, oldroot) failed");
            }
            let mut sb = [0u8; STAT_SIZE];
            if call_stat(
                c"/oldroot/proc/self/status".as_ptr() as u64,
                sb.as_mut_ptr() as u64,
            ) != Some(0)
            {
                return Err("the old root's /proc is not procfs at /oldroot/proc");
            }
            if call_stat(
                c"/oldroot/tmp/oldroot".as_ptr() as u64,
                sb.as_mut_ptr() as u64,
            ) != Some(ENOENT)
            {
                return Err("the new root's tmpfs is still mounted under the old root's /tmp");
            }
            let newroot = match call_open(c"/newroot".as_ptr() as u64, O_PATH) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("open(/newroot, O_PATH) failed"),
            };
            let link = alloc::format!("/oldroot/proc/self/fd/{newroot}\0");
            let mut buf = [0u8; 64];
            let n = call_readlink(
                link.as_ptr() as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
            );
            if n != Some(8) || &buf[..8] != b"/newroot" {
                return Err("readlink(/oldroot/proc/self/fd/N) did not name /newroot");
            }
            if !zero(
                Syscall::Mount.raw(),
                a4(
                    c"/oldroot/".as_ptr() as u64,
                    c"/newroot/".as_ptr() as u64,
                    0,
                    MS_BIND | MS_REC,
                    0,
                ),
            ) {
                return Err("mount(/oldroot/, /newroot/, MS_BIND|MS_REC) failed");
            }
            if call_stat(
                c"/newroot/proc/self/status".as_ptr() as u64,
                sb.as_mut_ptr() as u64,
            ) != Some(0)
            {
                return Err("the recursive bind of the old root lost its /proc");
            }
            Ok(())
        })();
        narf_filesystem::procfs::__test_fd_path_hook_restore(saved_fd_path);
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/userns-pivot",
    smoke_abi_userns_pivot_root_keeps_the_old_roots_mounts
);

// ── bubblewrap's sandbox setup, replayed syscall for syscall ─────────────
//
// Both sequences below were recorded with `strace -f` on Linux 7.3 (CachyOS):
// `bwrap --unshare-user --dev-bind / / true` (bubblewrap 0.13.1, what a user
// or Flatpak runs) and Steam's `srt-bwrap --bind / / true` (bubblewrap
// 0.11.2, run by `steam-runtime-check-requirements` to decide whether Steam
// can start at all). The setup is the same up to the first pivot_root; the
// two builds then bind the old root onto the new one differently, and finish
// with the same rprivate + lazy unmount of the old root and the second
// pivot_root(".", ".") into newroot.

/// Which recorded bubblewrap sequence to replay.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum BwrapBuild {
    /// bubblewrap 0.13.1: binds via openat2(RESOLVE_IN_ROOT) and
    /// `/proc/self/fd/N` magic links through its own bind of oldroot/proc.
    V0_13,
    /// bubblewrap 0.11.2 (Steam's srt-bwrap): binds by path, then reads
    /// `/oldroot/proc/self/fd/N` and `/proc/self/mountinfo` to remount.
    V0_11,
    /// bubblewrap 0.13.1 with `--ro-bind / / --dev /dev`, the shape of
    /// glycin's image-loader sandbox: the bound root made read-only, then a
    /// fresh tmpfs on its /dev with device binds, links, its own `shm` and a
    /// new devpts instance ([`bwrap_mount_dev`]).
    V0_13Dev,
    /// Only the namespace setup and pivot_root of bubblewrap 0.13.1, then
    /// the scoped `openat2` walks of `ns_stages.c` stage 4 over the old root
    /// ([`bwrap_scoped_walk`]).
    ScopedWalk,
}

/// Fail a replay step: name it, and log what the syscall returned.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_step(step: &'static str, got: Option<i64>, ok: bool) -> Result<i64, &'static str> {
    use core::fmt::Write as _;
    if ok {
        return Ok(got.unwrap_or(0));
    }
    let _ = writeln!(narf_console::Writer, "userns-bwrap: {step} = {got:?}");
    Err(step)
}

/// A syscall that must return 0.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_zero(step: &'static str, num: u32, args: SyscallArgs) -> Result<(), &'static str> {
    let got = call(num, args);
    bwrap_step(step, got, got == Some(0)).map(|_| ())
}

/// A syscall that must return a descriptor.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_fd(step: &'static str, num: u32, args: SyscallArgs) -> Result<u64, &'static str> {
    let got = call(num, args);
    bwrap_step(step, got, got.is_some_and(|fd| fd >= 0)).map(|fd| fd as u64)
}

/// `readlink(path)` must name `want`.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_readlink(step: &'static str, path: &str, want: &str) -> Result<(), &'static str> {
    use core::fmt::Write as _;
    let path = alloc::format!("{path}\0");
    let mut buf = [0u8; 256];
    let got = call_readlink(
        path.as_ptr() as u64,
        buf.as_mut_ptr() as u64,
        buf.len() as u64,
    );
    if let Some(n) = got.filter(|n| *n >= 0) {
        if &buf[..n as usize] == want.as_bytes() {
            return Ok(());
        }
        let text = core::str::from_utf8(&buf[..n as usize]).unwrap_or("<non-utf8>");
        let _ = writeln!(narf_console::Writer, "userns-bwrap: {step} = {text:?}");
        return Err(step);
    }
    bwrap_step(step, got, false).map(|_| ())
}

/// `fstat(fd)` must report a directory.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_fstat_dir(step: &'static str, fd: u64) -> Result<(), &'static str> {
    let mut sb = [0u8; STAT_SIZE];
    let got = call(Syscall::Fstat.raw(), a1(fd, sb.as_mut_ptr() as u64));
    bwrap_step(
        step,
        got,
        got == Some(0) && stat_mode(&sb) & 0o170000 == 0o040000,
    )
    .map(|_| ())
}

/// `stat(path)`'s raw result, for the existence checks.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_stat(path: &core::ffi::CStr) -> Option<i64> {
    let mut sb = [0u8; STAT_SIZE];
    call_stat(path.as_ptr() as u64, sb.as_mut_ptr() as u64)
}

/// `openat2(dirfd, path, how)`: `struct open_how { flags, mode, resolve }`.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_openat2(
    step: &'static str,
    dirfd: u64,
    path: &core::ffi::CStr,
    flags: u64,
    resolve: u64,
) -> Result<u64, &'static str> {
    let how = [flags, 0u64, resolve];
    bwrap_fd(
        step,
        Syscall::Openat2.raw(),
        a3(dirfd, path.as_ptr() as u64, how.as_ptr() as u64, 24),
    )
}

/// Read `/proc/self/mountinfo` through bubblewrap's `/proc` descriptor and
/// list the mount points `bind_mount()` would remount for `root`: the topmost
/// mount AT `root`, then every mount below it by parent id, skipping one a
/// later sibling covers (bubblewrap's `parse_mountinfo` / `collect_mounts`).
/// Each comes with the `MS_*` flags its options name (`decode_mountoptions`),
/// which the remount restates: some may be locked.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_mount_tab(
    proc_fd: u64,
    root: &str,
) -> Result<alloc::vec::Vec<(alloc::string::String, u64)>, &'static str> {
    use alloc::vec::Vec;
    use core::fmt::Write as _;
    const O_CLOEXEC: u64 = 0o2_000_000;
    let fd = bwrap_fd(
        "openat(proc_fd, self/mountinfo)",
        Syscall::Openat.raw(),
        a3(proc_fd, c"self/mountinfo".as_ptr() as u64, O_CLOEXEC, 0),
    )?;
    let mut text = Vec::new();
    loop {
        let mut chunk = [0u8; 1024];
        match call(
            Syscall::Read.raw(),
            a2(fd, chunk.as_mut_ptr() as u64, chunk.len() as u64),
        ) {
            Some(0) => break,
            Some(n) if n > 0 => text.extend_from_slice(&chunk[..n as usize]),
            other => {
                let _ = call(Syscall::Close.raw(), a0(fd));
                return bwrap_step("read(self/mountinfo)", other, false).map(|_| Vec::new());
            }
        }
    }
    let _ = call(Syscall::Close.raw(), a0(fd));
    let text = core::str::from_utf8(&text).map_err(|_| "mountinfo is not UTF-8")?;
    let decode = |options: &str| -> u64 {
        const FLAGS: [(&str, u64); 7] = [
            ("ro", 0x1),
            ("nosuid", 0x2),
            ("nodev", 0x4),
            ("noexec", 0x8),
            ("noatime", 0x400),
            ("nodiratime", 0x800),
            ("relatime", 1 << 21),
        ];
        (FLAGS.iter())
            .filter(|(name, _)| options.split(',').any(|option| option == *name))
            .fold(0, |flags, (_, flag)| flags | *flag)
    };
    // (id, parent id, mount point, flags) per line, in file order.
    let lines: Vec<(u64, u64, &str, u64)> = text
        .lines()
        .filter_map(|line| {
            let mut f = line.split(' ');
            let id = f.next()?.parse().ok()?;
            let parent = f.next()?.parse().ok()?;
            let _devno = f.next()?;
            let _mnt_root = f.next()?;
            Some((id, parent, f.next()?, decode(f.next()?)))
        })
        .collect();
    let Some(top) = lines.iter().rposition(|(_, _, path, _)| *path == root) else {
        let _ = writeln!(narf_console::Writer, "userns-bwrap: mountinfo:\n{text}");
        return Err("bind_mount: the destination is not in /proc/self/mountinfo");
    };
    let mut out = alloc::vec![(alloc::string::String::from(root), lines[top].3)];
    let mut stack = alloc::vec![lines[top].0];
    while let Some(parent) = stack.pop() {
        let children: Vec<usize> = (0..lines.len()).filter(|&i| lines[i].1 == parent).collect();
        for (k, &i) in children.iter().enumerate() {
            let path = lines[i].2;
            let covered = children[k + 1..].iter().any(|&j| {
                let later = lines[j].2;
                later == path
                    || (path.starts_with(later) && path.as_bytes().get(later.len()) == Some(&b'/'))
            });
            if !covered {
                out.push((alloc::string::String::from(path), lines[i].3));
            }
            stack.push(lines[i].0);
        }
    }
    Ok(out)
}

/// `ns_stages.c` stage 4: after `unshare(NEWUSER|NEWNS)`, `MS_SLAVE|MS_REC`,
/// a tmpfs on /tmp and `pivot_root("/tmp", "oldroot")`, scoped `openat2`
/// walks from a descriptor on `/oldroot` that cross into the mounts below
/// it (`/proc`, and the tmpfs at `/tmp`). Linux's walk reaches them through
/// `nd->root`'s mount tree, so IN_ROOT, IN_ROOT|NO_MAGICLINKS and BENEATH
/// succeed, and only NO_XDEV refuses the crossing (EXDEV).
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_scoped_walk() -> Result<(), &'static str> {
    const O_PATH: u64 = 0o10_000_000;
    const O_RDONLY: u64 = 0;
    const O_NOCTTY: u64 = 0o400;
    const O_CLOEXEC: u64 = 0o2_000_000;
    const EXDEV: i64 = -18;
    const RESOLVE_NO_XDEV: u64 = 0x01;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_BENEATH: u64 = 0x08;
    const RESOLVE_IN_ROOT: u64 = 0x10;
    let old = bwrap_fd(
        "openat(/oldroot, O_PATH)",
        Syscall::Openat.raw(),
        a3(
            AT_FDCWD,
            c"/oldroot".as_ptr() as u64,
            O_RDONLY | O_NOCTTY | O_CLOEXEC | O_PATH,
            0,
        ),
    )?;
    let new_root = bwrap_fd(
        "openat(/, O_PATH)",
        Syscall::Openat.raw(),
        a3(
            AT_FDCWD,
            c"/".as_ptr() as u64,
            O_RDONLY | O_NOCTTY | O_CLOEXEC | O_PATH,
            0,
        ),
    )?;
    let on_mount = bwrap_fd(
        "openat(/oldroot/tmp, O_PATH)",
        Syscall::Openat.raw(),
        a3(
            AT_FDCWD,
            c"/oldroot/tmp".as_ptr() as u64,
            O_RDONLY | O_NOCTTY | O_CLOEXEC | O_PATH,
            0,
        ),
    )?;
    let probe_at = |dir: u64,
                    step: &'static str,
                    path: &core::ffi::CStr,
                    resolve: u64,
                    want_ok: Option<i64>|
     -> Result<(), &'static str> {
        let how = [O_PATH | O_CLOEXEC, 0u64, resolve];
        let got = call(
            Syscall::Openat2.raw(),
            a3(dir, path.as_ptr() as u64, how.as_ptr() as u64, 24),
        );
        let ok = match want_ok {
            None => got.is_some_and(|fd| fd >= 0),
            Some(errno) => got == Some(errno),
        };
        if let Some(fd) = got.filter(|fd| *fd >= 0) {
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
        }
        bwrap_step(step, got, ok).map(|_| ())
    };
    let probe = |step: &'static str,
                 path: &core::ffi::CStr,
                 resolve: u64,
                 want_ok: Option<i64>|
     -> Result<(), &'static str> { probe_at(old, step, path, resolve, want_ok) };
    // Every row of `ns_stages.c 4 alt`: from the new root, the old root's
    // mounts are below the dirfd.
    probe_at(
        new_root,
        "from /: IN_ROOT",
        c"/oldroot/proc",
        RESOLVE_IN_ROOT,
        None,
    )?;
    probe_at(
        new_root,
        "from /: BENEATH",
        c"oldroot/proc",
        RESOLVE_BENEATH,
        None,
    )?;
    probe_at(
        new_root,
        "from /: IN_ROOT oldroot",
        c"/oldroot",
        RESOLVE_IN_ROOT,
        None,
    )?;
    // From a dirfd that is itself a mount root, a name inside it.
    probe_at(
        on_mount,
        "on a mount: IN_ROOT .",
        c".",
        RESOLVE_IN_ROOT,
        None,
    )?;
    probe_at(
        on_mount,
        "on a mount: BENEATH ..",
        c"..",
        RESOLVE_BENEATH,
        Some(EXDEV),
    )?;
    probe_at(
        on_mount,
        "on a mount: IN_ROOT /..",
        c"/..",
        RESOLVE_IN_ROOT,
        None,
    )?;
    for (path, rel) in [
        (c"/proc", c"proc"),
        (c"/tmp", c"tmp"),
        (c"/abi-bwrap-cwd", c"abi-bwrap-cwd"),
    ] {
        probe("IN_ROOT", path, RESOLVE_IN_ROOT, None)?;
        probe(
            "IN_ROOT|NO_MAGICLINKS",
            path,
            RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS,
            None,
        )?;
        probe("IN_ROOT, relative", rel, RESOLVE_IN_ROOT, None)?;
        probe("BENEATH, relative", rel, RESOLVE_BENEATH, None)?;
        probe("BENEATH, absolute", path, RESOLVE_BENEATH, Some(EXDEV))?;
    }
    probe("IN_ROOT, dotdot clamps", c"/../proc", RESOLVE_IN_ROOT, None)?;
    probe("BENEATH, dotdot", c"..", RESOLVE_BENEATH, Some(EXDEV))?;
    probe("NO_XDEV into /proc", c"proc", RESOLVE_NO_XDEV, Some(EXDEV))?;
    probe("NO_XDEV into /tmp", c"tmp", RESOLVE_NO_XDEV, Some(EXDEV))?;
    probe(
        "IN_ROOT|NO_XDEV into /proc",
        c"/proc",
        RESOLVE_IN_ROOT | RESOLVE_NO_XDEV,
        Some(EXDEV),
    )?;
    probe(
        "NO_XDEV within the mount",
        c"abi-bwrap-cwd",
        RESOLVE_NO_XDEV,
        None,
    )?;
    for fd in [on_mount, new_root, old] {
        let _ = call(Syscall::Close.raw(), a0(fd));
    }
    Ok(())
}

/// Replay one recorded bubblewrap sandbox setup as the clone child `child`,
/// with `proc_fd` the `/proc` descriptor its parent opened before cloning.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_replay(build: BwrapBuild, child: u64, proc_fd: u64) -> Result<(), &'static str> {
    const O_RDONLY: u64 = 0;
    const O_RDWR: u64 = 0o2;
    const O_NOCTTY: u64 = 0o400;
    const O_DIRECTORY: u64 = 0o200_000;
    const O_NOFOLLOW: u64 = 0o400_000;
    const O_CLOEXEC: u64 = 0o2_000_000;
    const O_PATH: u64 = 0o10_000_000;
    const MS_NOSUID: u64 = 0x2;
    const MS_NODEV: u64 = 0x4;
    const MS_REMOUNT: u64 = 0x20;
    const MS_BIND: u64 = 0x1000;
    const MS_REC: u64 = 0x4000;
    const MS_SILENT: u64 = 0x8000;
    const MS_PRIVATE: u64 = 1 << 18;
    const MS_SLAVE: u64 = 1 << 19;
    const MS_MGC_VAL: u64 = 0xC0ED_0000;
    const MNT_DETACH: u64 = 2;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_IN_ROOT: u64 = 0x10;
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_RECURSIVE: u64 = 0x8000;
    const AT_EACCESS: u64 = 0x200;
    const MOUNT_ATTR_RDONLY: u64 = 0x1;
    const MOUNT_ATTR_NOSUID: u64 = 0x2;
    const MOUNT_ATTR_NODEV: u64 = 0x4;
    const EEXIST: i64 = -17;
    const EINVAL: i64 = -22;
    const ENOENT: i64 = -2;
    let mount = |step: &'static str, src: u64, dst: u64, fstype: u64, flags: u64| {
        bwrap_zero(step, Syscall::Mount.raw(), a4(src, dst, fstype, flags, 0))
    };

    set_task(child);
    // `write_uid_gid_map`: through the /proc fd the parent opened.
    let self_fd = bwrap_fd(
        "openat(proc_fd, self, O_PATH)",
        Syscall::Openat.raw(),
        a3(proc_fd, c"self".as_ptr() as u64, O_RDONLY | O_PATH, 0),
    )?;
    for (step, file, data) in [
        ("write uid_map", c"uid_map", &b"1000 1000 1\n"[..]),
        ("write setgroups", c"setgroups", &b"deny\n"[..]),
        ("write gid_map", c"gid_map", &b"1000 1000 1\n"[..]),
    ] {
        let fd = bwrap_fd(
            step,
            Syscall::Openat.raw(),
            a3(self_fd, file.as_ptr() as u64, O_RDWR | O_CLOEXEC, 0),
        )?;
        let wrote = call(
            Syscall::Write.raw(),
            a2(fd, data.as_ptr() as u64, data.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd));
        bwrap_step(step, wrote, wrote == Some(data.len() as i64))?;
    }
    let _ = call(Syscall::Close.raw(), a0(self_fd));

    mount(
        "mount(NULL, /, MS_SLAVE|MS_REC)",
        0,
        c"/".as_ptr() as u64,
        0,
        MS_REC | MS_SILENT | MS_SLAVE,
    )?;
    mount(
        "mount(tmpfs, /tmp)",
        c"tmpfs".as_ptr() as u64,
        c"/tmp".as_ptr() as u64,
        c"tmpfs".as_ptr() as u64,
        MS_NOSUID | MS_NODEV,
    )?;
    bwrap_zero(
        "chdir(/tmp)",
        Syscall::Chdir.raw(),
        a0(c"/tmp".as_ptr() as u64),
    )?;
    bwrap_zero(
        "mkdir(newroot)",
        Syscall::Mkdir.raw(),
        a1(c"newroot".as_ptr() as u64, 0o755),
    )?;
    mount(
        "mount(newroot, newroot, MS_BIND|MS_REC)",
        c"newroot".as_ptr() as u64,
        c"newroot".as_ptr() as u64,
        0,
        MS_MGC_VAL | MS_BIND | MS_REC | MS_SILENT,
    )?;
    bwrap_zero(
        "mkdir(oldroot)",
        Syscall::Mkdir.raw(),
        a1(c"oldroot".as_ptr() as u64, 0o755),
    )?;
    bwrap_zero(
        "pivot_root(/tmp, oldroot)",
        Syscall::PivotRoot.raw(),
        a1(c"/tmp".as_ptr() as u64, c"oldroot".as_ptr() as u64),
    )?;
    bwrap_zero("chdir(/)", Syscall::Chdir.raw(), a0(c"/".as_ptr() as u64))?;
    if build == BwrapBuild::ScopedWalk {
        return bwrap_scoped_walk();
    }

    match build {
        BwrapBuild::ScopedWalk => {}
        BwrapBuild::V0_13 | BwrapBuild::V0_13Dev => {
            // Its own /proc, bound from the old root's.
            bwrap_zero(
                "mkdir(proc)",
                Syscall::Mkdir.raw(),
                a1(c"proc".as_ptr() as u64, 0o755),
            )?;
            mount(
                "mount(oldroot/proc, proc, MS_BIND|MS_REC)",
                c"oldroot/proc".as_ptr() as u64,
                c"proc".as_ptr() as u64,
                0,
                MS_BIND | MS_REC | MS_SILENT,
            )?;
            // setup_newroot: the --dev-bind source and destination.
            let old = bwrap_fd(
                "openat(/oldroot, O_PATH)",
                Syscall::Openat.raw(),
                a3(
                    AT_FDCWD,
                    c"/oldroot".as_ptr() as u64,
                    O_RDONLY | O_NOCTTY | O_CLOEXEC | O_PATH,
                    0,
                ),
            )?;
            let source = bwrap_openat2(
                "openat2(/oldroot, /, RESOLVE_IN_ROOT)",
                old,
                c"/",
                O_RDONLY | O_PATH,
                RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT,
            )?;
            bwrap_fstat_dir("fstat(source)", source)?;
            let new = bwrap_fd(
                "openat(/newroot, O_PATH)",
                Syscall::Openat.raw(),
                a3(
                    AT_FDCWD,
                    c"/newroot".as_ptr() as u64,
                    O_RDONLY | O_NOCTTY | O_CLOEXEC | O_PATH,
                    0,
                ),
            )?;
            let dest_dir = bwrap_openat2(
                "openat2(/newroot, /, RESOLVE_IN_ROOT)",
                new,
                c"/",
                O_RDONLY | O_CLOEXEC | O_PATH | O_DIRECTORY,
                RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT,
            )?;
            let got = call(
                Syscall::Mkdirat.raw(),
                a2(dest_dir, c".".as_ptr() as u64, 0o755),
            );
            bwrap_step("mkdirat(dest, .)", got, got == Some(EEXIST))?;
            let dest = bwrap_fd(
                "openat(dest, ., O_PATH|O_NOFOLLOW)",
                Syscall::Openat.raw(),
                a3(
                    dest_dir,
                    c".".as_ptr() as u64,
                    O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_PATH,
                    0,
                ),
            )?;
            bwrap_fstat_dir("fstat(dest)", dest)?;
            bwrap_readlink(
                "readlink(/proc/self/fd/<dest>)",
                &alloc::format!("/proc/self/fd/{dest}"),
                "/newroot",
            )?;
            let src_link = alloc::format!("/proc/self/fd/{source}\0");
            let dst_link = alloc::format!("/proc/self/fd/{dest}\0");
            mount(
                "mount(/proc/self/fd/<source>, /proc/self/fd/<dest>, MS_BIND|MS_REC)",
                src_link.as_ptr() as u64,
                dst_link.as_ptr() as u64,
                0,
                MS_BIND | MS_REC | MS_SILENT,
            )?;
            let attr_fd = bwrap_fd(
                "openat(/newroot, O_PATH) for mount_setattr",
                Syscall::Openat.raw(),
                a3(
                    AT_FDCWD,
                    c"/newroot".as_ptr() as u64,
                    O_RDONLY | O_CLOEXEC | O_PATH,
                    0,
                ),
            )?;
            // `--dev-bind` only adds nosuid; `--ro-bind` makes the tree
            // read-only and nodev as well.
            let attr_set = if build == BwrapBuild::V0_13Dev {
                MOUNT_ATTR_RDONLY | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV
            } else {
                MOUNT_ATTR_NOSUID
            };
            let attr = [attr_set, 0u64, 0, 0];
            bwrap_zero(
                "mount_setattr(/newroot, AT_RECURSIVE, NOSUID)",
                Syscall::MountSetattr.raw(),
                SyscallArgs {
                    arg0: attr_fd,
                    arg1: c"".as_ptr() as u64,
                    arg2: AT_EMPTY_PATH | AT_RECURSIVE,
                    arg3: attr.as_ptr() as u64,
                    arg4: 32,
                    arg5: 0,
                },
            )?;
        }
        BwrapBuild::V0_11 => {
            for (step, path) in [
                ("stat(/oldroot/)", c"/oldroot/"),
                ("stat(/newroot)", c"/newroot"),
                ("stat(/newroot/)", c"/newroot/"),
            ] {
                let got = bwrap_stat(path);
                bwrap_step(step, got, got == Some(0))?;
            }
            mount(
                "mount(/oldroot/, /newroot/, MS_BIND|MS_REC)",
                c"/oldroot/".as_ptr() as u64,
                c"/newroot/".as_ptr() as u64,
                0,
                MS_BIND | MS_REC | MS_SILENT,
            )?;
            // realpath("/newroot/").
            let mut buf = [0u8; 64];
            let got = call_readlink(
                c"/newroot".as_ptr() as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
            );
            bwrap_step("readlink(/newroot)", got, got == Some(EINVAL))?;
            bwrap_zero(
                "faccessat2(/newroot/, F_OK, AT_EACCESS)",
                Syscall::Faccessat2.raw(),
                a3(AT_FDCWD, c"/newroot/".as_ptr() as u64, 0, AT_EACCESS),
            )?;
            let dest = bwrap_fd(
                "openat(/newroot, O_PATH)",
                Syscall::Openat.raw(),
                a3(
                    AT_FDCWD,
                    c"/newroot".as_ptr() as u64,
                    O_RDONLY | O_CLOEXEC | O_PATH,
                    0,
                ),
            )?;
            bwrap_readlink(
                "readlink(/oldroot/proc/self/fd/<dest>)",
                &alloc::format!("/oldroot/proc/self/fd/{dest}"),
                "/newroot",
            )?;
            for (path, current) in bwrap_mount_tab(proc_fd, "/newroot")? {
                let target = alloc::format!("{path}\0");
                mount(
                    "mount(none, <bound mount>, MS_BIND|MS_REMOUNT|MS_NOSUID|MS_NODEV)",
                    c"none".as_ptr() as u64,
                    target.as_ptr() as u64,
                    0,
                    current | MS_NOSUID | MS_NODEV | MS_REMOUNT | MS_BIND | MS_SILENT,
                )?;
            }
        }
    }

    if build == BwrapBuild::V0_13Dev {
        bwrap_mount_dev()?;
    }

    mount(
        "mount(oldroot, oldroot, MS_REC|MS_PRIVATE)",
        c"oldroot".as_ptr() as u64,
        c"oldroot".as_ptr() as u64,
        0,
        MS_REC | MS_SILENT | MS_PRIVATE,
    )?;
    bwrap_zero(
        "umount2(oldroot, MNT_DETACH)",
        Syscall::Umount2.raw(),
        a1(c"oldroot".as_ptr() as u64, MNT_DETACH),
    )?;
    // The second pivot.
    let oldrootfd = bwrap_fd(
        "open(/, O_DIRECTORY)",
        Syscall::Openat.raw(),
        a3(AT_FDCWD, c"/".as_ptr() as u64, O_RDONLY | O_DIRECTORY, 0),
    )?;
    bwrap_zero(
        "chdir(/newroot)",
        Syscall::Chdir.raw(),
        a0(c"/newroot".as_ptr() as u64),
    )?;
    bwrap_zero(
        "pivot_root(., .)",
        Syscall::PivotRoot.raw(),
        a1(c".".as_ptr() as u64, c".".as_ptr() as u64),
    )?;
    bwrap_zero("fchdir(oldrootfd)", Syscall::Fchdir.raw(), a0(oldrootfd))?;
    bwrap_zero(
        "umount2(., MNT_DETACH)",
        Syscall::Umount2.raw(),
        a1(c".".as_ptr() as u64, MNT_DETACH),
    )?;
    bwrap_zero(
        "chdir(/) after the second pivot",
        Syscall::Chdir.raw(),
        a0(c"/".as_ptr() as u64),
    )?;
    // bubblewrap returns to the caller's working directory, then execs.
    bwrap_zero(
        "chdir(old cwd)",
        Syscall::Chdir.raw(),
        a0(c"/abi-bwrap-cwd".as_ptr() as u64),
    )?;

    // The sandbox root IS the host root (`--bind / /`): its directories are
    // there, bubblewrap's staging directories are not, and /proc is procfs.
    let got = bwrap_stat(c"/abi-bwrap-cwd");
    bwrap_step("stat(/abi-bwrap-cwd) in the sandbox", got, got == Some(0))?;
    for (step, path) in [
        ("stat(/newroot) in the sandbox", c"/newroot"),
        ("stat(/oldroot) in the sandbox", c"/oldroot"),
    ] {
        let got = bwrap_stat(path);
        bwrap_step(step, got, got == Some(ENOENT))?;
    }
    let got = bwrap_stat(c"/proc/self/status");
    bwrap_step(
        "stat(/proc/self/status) in the sandbox",
        got,
        got == Some(0),
    )?;
    if build == BwrapBuild::V0_13Dev {
        bwrap_check_dev()?;
    }
    Ok(())
}

/// bubblewrap 0.13.1's `SETUP_MOUNT_DEV` for `--dev /dev`, as traced on the
/// hardware: a tmpfs on the bound root's /dev, the six device nodes bound
/// from the old root over files created in it, the stdio, `fd` and `core`
/// links, then its own `shm` and `pts` directories, a new devpts instance
/// on `pts`, and `ptmx -> pts/ptmx`.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_mount_dev() -> Result<(), &'static str> {
    const O_RDONLY: u64 = 0;
    const O_WRONLY: u64 = 0o1;
    const O_CREAT: u64 = 0o100;
    const O_EXCL: u64 = 0o200;
    const O_NOCTTY: u64 = 0o400;
    const O_DIRECTORY: u64 = 0o200_000;
    const O_NOFOLLOW: u64 = 0o400_000;
    const O_CLOEXEC: u64 = 0o2_000_000;
    const O_PATH: u64 = 0o10_000_000;
    const MS_NOSUID: u64 = 0x2;
    const MS_NODEV: u64 = 0x4;
    const MS_NOEXEC: u64 = 0x8;
    const MS_BIND: u64 = 0x1000;
    const MS_REC: u64 = 0x4000;
    const MS_SILENT: u64 = 0x8000;
    const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
    const RESOLVE_IN_ROOT: u64 = 0x10;
    const AT_EMPTY_PATH: u64 = 0x1000;
    const AT_RECURSIVE: u64 = 0x8000;
    const MOUNT_ATTR_NOSUID: u64 = 0x2;
    const EEXIST: i64 = -17;
    let close = |fd: u64| {
        let _ = call(Syscall::Close.raw(), a0(fd));
    };
    let open_newroot = |step: &'static str| {
        bwrap_fd(
            step,
            Syscall::Openat.raw(),
            a3(
                AT_FDCWD,
                c"/newroot".as_ptr() as u64,
                O_RDONLY | O_NOCTTY | O_CLOEXEC | O_PATH,
                0,
            ),
        )
    };

    // `ensure_dir`: the bound root already has a /dev.
    let newroot = open_newroot("openat(/newroot, O_PATH) for --dev")?;
    let root_dir = bwrap_openat2(
        "openat2(/newroot, /, RESOLVE_IN_ROOT) for --dev",
        newroot,
        c"/",
        O_RDONLY | O_CLOEXEC | O_PATH | O_DIRECTORY,
        RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT,
    )?;
    close(newroot);
    let got = call(
        Syscall::Mkdirat.raw(),
        a2(root_dir, c"dev".as_ptr() as u64, 0o755),
    );
    bwrap_step("mkdirat(newroot, dev)", got, got == Some(EEXIST))?;
    let mountpoint = bwrap_fd(
        "openat(newroot, dev, O_PATH|O_NOFOLLOW)",
        Syscall::Openat.raw(),
        a3(
            root_dir,
            c"dev".as_ptr() as u64,
            O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_PATH,
            0,
        ),
    )?;
    close(root_dir);
    let mountpoint_link = alloc::format!("/proc/self/fd/{mountpoint}\0");
    bwrap_zero(
        "mount(tmpfs, /proc/self/fd/<newroot/dev>, mode=0755)",
        Syscall::Mount.raw(),
        a4(
            c"tmpfs".as_ptr() as u64,
            mountpoint_link.as_ptr() as u64,
            c"tmpfs".as_ptr() as u64,
            MS_NOSUID | MS_NODEV,
            c"mode=0755".as_ptr() as u64,
        ),
    )?;
    close(mountpoint);

    let newroot = open_newroot("openat(/newroot, O_PATH) for the new /dev")?;
    let dev = bwrap_openat2(
        "openat2(/newroot, /dev, RESOLVE_IN_ROOT)",
        newroot,
        c"/dev",
        O_RDONLY | O_NOFOLLOW | O_PATH,
        RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT,
    )?;
    close(newroot);
    for (node, source, bound) in [
        (c"null", c"/dev/null", c"/newroot/dev/null"),
        (c"zero", c"/dev/zero", c"/newroot/dev/zero"),
        (c"full", c"/dev/full", c"/newroot/dev/full"),
        (c"random", c"/dev/random", c"/newroot/dev/random"),
        (c"urandom", c"/dev/urandom", c"/newroot/dev/urandom"),
        (c"tty", c"/dev/tty", c"/newroot/dev/tty"),
    ] {
        let created = bwrap_fd(
            "create_file(newroot/dev/<node>)",
            Syscall::Openat.raw(),
            a3(
                dev,
                node.as_ptr() as u64,
                O_WRONLY | O_CREAT | O_EXCL | O_NOCTTY | O_NOFOLLOW | O_CLOEXEC,
                0o444,
            ),
        )?;
        close(created);
        let dest = bwrap_fd(
            "openat(newroot/dev, <node>, O_PATH|O_NOFOLLOW)",
            Syscall::Openat.raw(),
            a3(
                dev,
                node.as_ptr() as u64,
                O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_PATH,
                0,
            ),
        )?;
        let old = bwrap_fd(
            "openat(/oldroot, O_PATH) for a device",
            Syscall::Openat.raw(),
            a3(
                AT_FDCWD,
                c"/oldroot".as_ptr() as u64,
                O_RDONLY | O_NOCTTY | O_CLOEXEC | O_PATH,
                0,
            ),
        )?;
        let src = bwrap_openat2(
            "openat2(/oldroot, /dev/<node>, RESOLVE_IN_ROOT)",
            old,
            source,
            O_RDONLY | O_PATH,
            RESOLVE_NO_MAGICLINKS | RESOLVE_IN_ROOT,
        )?;
        close(old);
        let src_link = alloc::format!("/proc/self/fd/{src}\0");
        let dest_link = alloc::format!("/proc/self/fd/{dest}\0");
        bwrap_zero(
            "mount(/proc/self/fd/<device>, /proc/self/fd/<dev node>, MS_BIND|MS_REC)",
            Syscall::Mount.raw(),
            a4(
                src_link.as_ptr() as u64,
                dest_link.as_ptr() as u64,
                0,
                MS_BIND | MS_REC | MS_SILENT,
                0,
            ),
        )?;
        close(src);
        close(dest);
        let attr_fd = bwrap_fd(
            "openat(/newroot/dev/<node>, O_PATH) for mount_setattr",
            Syscall::Openat.raw(),
            a3(
                AT_FDCWD,
                bound.as_ptr() as u64,
                O_RDONLY | O_CLOEXEC | O_PATH,
                0,
            ),
        )?;
        let attr = [MOUNT_ATTR_NOSUID, 0u64, 0, 0];
        bwrap_zero(
            "mount_setattr(/newroot/dev/<node>, AT_RECURSIVE, NOSUID)",
            Syscall::MountSetattr.raw(),
            SyscallArgs {
                arg0: attr_fd,
                arg1: c"".as_ptr() as u64,
                arg2: AT_EMPTY_PATH | AT_RECURSIVE,
                arg3: attr.as_ptr() as u64,
                arg4: 32,
                arg5: 0,
            },
        )?;
        close(attr_fd);
    }
    for (target, name) in [
        (c"/proc/self/fd/0", c"stdin"),
        (c"/proc/self/fd/1", c"stdout"),
        (c"/proc/self/fd/2", c"stderr"),
        (c"/proc/self/fd", c"fd"),
        (c"/proc/kcore", c"core"),
    ] {
        bwrap_zero(
            "symlinkat(<target>, newroot/dev, <name>)",
            Syscall::Symlinkat.raw(),
            a2(target.as_ptr() as u64, dev, name.as_ptr() as u64),
        )?;
    }
    // Its own shm and pts. The new tmpfs is empty whatever the bound root
    // had mounted below its /dev: those mounts are covered.
    bwrap_zero(
        "mkdirat(newroot/dev, shm)",
        Syscall::Mkdirat.raw(),
        a2(dev, c"shm".as_ptr() as u64, 0o755),
    )?;
    bwrap_zero(
        "mkdirat(newroot/dev, pts)",
        Syscall::Mkdirat.raw(),
        a2(dev, c"pts".as_ptr() as u64, 0o755),
    )?;
    let pts = bwrap_fd(
        "openat(newroot/dev, pts, O_PATH|O_NOFOLLOW)",
        Syscall::Openat.raw(),
        a3(
            dev,
            c"pts".as_ptr() as u64,
            O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_PATH,
            0,
        ),
    )?;
    let pts_link = alloc::format!("/proc/self/fd/{pts}\0");
    bwrap_zero(
        "mount(devpts, /proc/self/fd/<newroot/dev/pts>, newinstance)",
        Syscall::Mount.raw(),
        a4(
            c"devpts".as_ptr() as u64,
            pts_link.as_ptr() as u64,
            c"devpts".as_ptr() as u64,
            MS_NOSUID | MS_NOEXEC,
            c"newinstance,ptmxmode=0666,mode=620".as_ptr() as u64,
        ),
    )?;
    close(pts);
    bwrap_zero(
        "symlinkat(pts/ptmx, newroot/dev, ptmx)",
        Syscall::Symlinkat.raw(),
        a2(c"pts/ptmx".as_ptr() as u64, dev, c"ptmx".as_ptr() as u64),
    )?;
    close(dev);
    Ok(())
}

/// What the sandbox sees of its `--dev /dev`: bubblewrap's own `shm` (not
/// the host's, which the tmpfs covers), the bound device nodes, and the
/// `ptmx` link into its devpts.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn bwrap_check_dev() -> Result<(), &'static str> {
    let mut sb = [0u8; STAT_SIZE];
    let got = call_stat(c"/dev/shm".as_ptr() as u64, sb.as_mut_ptr() as u64);
    bwrap_step(
        "stat(/dev/shm) in the sandbox",
        got,
        got == Some(0) && stat_mode(&sb) & 0o170000 == 0o040000,
    )?;
    let got = bwrap_stat(c"/dev/shm/host-marker");
    bwrap_step(
        "stat(/dev/shm/host-marker) in the sandbox",
        got,
        got == Some(ENOENT),
    )?;
    let got = call_stat(c"/dev/null".as_ptr() as u64, sb.as_mut_ptr() as u64);
    bwrap_step(
        "stat(/dev/null) in the sandbox",
        got,
        got == Some(0) && stat_mode(&sb) & 0o170000 == 0o020000,
    )?;
    bwrap_readlink(
        "readlink(/dev/ptmx) in the sandbox",
        "/dev/ptmx",
        "pts/ptmx",
    )
}

/// Run [`bwrap_replay`] the way bubblewrap starts it: an unprivileged
/// uid-1000 parent opens `/proc` (O_PATH) and makes the sandbox child with
/// `clone(CLONE_NEWNS | CLONE_NEWUSER | SIGCHLD)`.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn with_bwrap_sandbox(build: BwrapBuild) -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const O_PATH: u64 = 0o10_000_000;
        // The procfs wiring a booted kernel installs at init.
        install_idmap_proc_hooks()?;
        let _mountinfo = narf_filesystem::procfs::MountinfoHookGuard::install(
            crate::handlers::proc_ns_mountinfo,
        );
        let saved_pidns = narf_filesystem::procfs::__test_pidns_hooks_snapshot();
        narf_filesystem::procfs::install_proc_pidns_hooks(
            crate::handlers::proc_current_outer_pid,
            crate::handlers::proc_pid_resolve,
            crate::handlers::proc_pid_report,
            crate::handlers::proc_current_tid,
        );
        let saved_fd_path = narf_filesystem::procfs::__test_fd_path_hook_snapshot();
        narf_filesystem::procfs::__test_fd_path_hook_restore(crate::handlers::fd_path_of as usize);
        let mut host_shm = None;
        let result = (|| {
            install_test_address_space()?;
            // The host's /dev/shm is a tmpfs of its own below /dev, so the
            // bound copy of / brings a copy of it to /newroot/dev/shm.
            if build == BwrapBuild::V0_13Dev {
                let auth = narf_filesystem::bootstrap_mount_authority();
                let shm =
                    narf_filesystem::MemFs::with_seeds("bwrap-host-shm", &[("host-marker", b"x")]);
                host_shm = Some(
                    narf_filesystem::registry()
                        .mount(&auth, "/dev/shm", shm)
                        .map_err(|_| "could not mount the host's /dev/shm")?,
                );
            }
            narf_scheduler::__reset_queues_for_test();
            // The host root's /tmp and the caller's working directory.
            narf_filesystem::__test_ensure_mount_target("/tmp");
            narf_filesystem::__test_ensure_mount_target("/abi-bwrap-cwd");
            if call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0)
                || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
            {
                return Err("could not drop the test task to host uid/gid 1000");
            }
            drop_all_caps();
            if call(Syscall::Chdir.raw(), a0(c"/abi-bwrap-cwd".as_ptr() as u64)) != Some(0) {
                return Err("chdir to the caller's working directory failed");
            }
            let proc_fd = bwrap_fd(
                "openat(/proc, O_PATH)",
                Syscall::Openat.raw(),
                a3(AT_FDCWD, c"/proc".as_ptr() as u64, O_PATH, 0),
            )?;
            let child = clone_child(CLONE_NEWNS | CLONE_NEWUSER)
                .map_err(|_| "clone(CLONE_NEWNS|CLONE_NEWUSER) failed")?;
            let replay = bwrap_replay(build, child, proc_fd);
            release_clone_child(child);
            replay
        })();
        if let Some(handle) = host_shm.take() {
            let _ = narf_filesystem::registry().unmount(&handle, "/dev/shm");
        }
        narf_filesystem::procfs::__test_fd_path_hook_restore(saved_fd_path);
        narf_filesystem::procfs::__test_pidns_hooks_restore(saved_pidns);
        result
    })
}

/// `bwrap --unshare-user --dev-bind / / true` (bubblewrap 0.13.1).
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn smoke_abi_userns_bwrap_0_13_dev_bind_root() -> TestResult {
    with_bwrap_sandbox(BwrapBuild::V0_13)
}
#[cfg(all(feature = "container", target_arch = "x86_64"))]
kernel_test_in!(
    "syscall_abi/userns-bwrap",
    smoke_abi_userns_bwrap_0_13_dev_bind_root
);

/// Steam's `srt-bwrap --bind / / true` (bubblewrap 0.11.2), the probe
/// `steam-runtime-check-requirements` runs before Steam starts.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn smoke_abi_userns_bwrap_0_11_bind_root() -> TestResult {
    with_bwrap_sandbox(BwrapBuild::V0_11)
}
#[cfg(all(feature = "container", target_arch = "x86_64"))]
kernel_test_in!(
    "syscall_abi/userns-bwrap",
    smoke_abi_userns_bwrap_0_11_bind_root
);

/// `bwrap --unshare-user --ro-bind / / --dev /dev true` (bubblewrap 0.13.1),
/// the /dev glycin's image loaders get. It failed "Can't create /dev/shm:
/// File exists": the bound root's /dev/shm mount showed through the tmpfs.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn smoke_abi_userns_bwrap_0_13_dev_over_bound_root() -> TestResult {
    with_bwrap_sandbox(BwrapBuild::V0_13Dev)
}
#[cfg(all(feature = "container", target_arch = "x86_64"))]
kernel_test_in!(
    "syscall_abi/userns-bwrap-dev",
    smoke_abi_userns_bwrap_0_13_dev_over_bound_root
);

fn smoke_abi_caps_unshare_needs_sys_admin_except_newuser() -> TestResult {
    with_setup(|| {
        // `unshare_nsproxy_namespaces` gates CLONE_NEWNS|NEWUTS|NEWIPC|
        // NEWNET|NEWPID|NEWCGROUP|NEWTIME on CAP_SYS_ADMIN — and pointedly
        // does NOT gate CLONE_NEWUSER. Creating a user namespace
        // unprivileged is the entire point of user namespaces; gating it
        // would invert the feature.
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        drop_all_caps();
        match call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) {
            Some(-1) => {}
            Some(0) => return Err("an unprivileged task unshared its mount namespace"),
            _ => return Err("unprivileged unshare(CLONE_NEWNS): want -EPERM"),
        }
        match call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) {
            Some(0) => Ok(()),
            Some(-1) => Err("unshare(CLONE_NEWUSER) was gated on CAP_SYS_ADMIN; Linux allows it"),
            _ => Err("unprivileged unshare(CLONE_NEWUSER) should succeed"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_unshare_needs_sys_admin_except_newuser
);

/// `kernel/nsproxy.c::copy_namespaces` — the clone(2)/clone3(2) twin of the
/// unshare gate above:
///
///     struct user_namespace *user_ns = task_cred_xxx(tsk, user_ns);
///     if (likely(!(flags & (CLONE_NS_ALL & ~CLONE_NEWUSER)))) { ... }
///     else if (!ns_capable(user_ns, CAP_SYS_ADMIN))
///             return -EPERM;
///
/// asked of the CHILD's credential. Without CLONE_NEWUSER that is a copy of
/// the caller's, so an unprivileged clone creating any other namespace is
/// -EPERM and no child exists. With CLONE_NEWUSER `copy_creds` has already
/// bound the credential to the new user namespace with a full capability
/// set, so the same clone succeeds — which is how bubblewrap, Chromium's
/// zygote and Steam's pressure-vessel create their sandboxes unprivileged.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn smoke_abi_caps_clone_new_namespaces_need_sys_admin() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        const CLONE_NEWCGROUP: u64 = 0x0200_0000;
        const CLONE_NEWUTS: u64 = 0x0400_0000;
        const CLONE_NEWIPC: u64 = 0x0800_0000;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const CLONE_NEWPID: u64 = 0x2000_0000;
        const CLONE_NEWNET: u64 = 0x4000_0000;

        install_test_address_space()?;
        narf_scheduler::__reset_queues_for_test();
        if call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0)
            || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
        {
            return Err("could not drop the test task to host uid/gid 1000");
        }
        drop_all_caps();
        for flag in [
            CLONE_NEWNS,
            CLONE_NEWUTS,
            CLONE_NEWIPC,
            CLONE_NEWPID,
            CLONE_NEWNET,
            CLONE_NEWCGROUP,
        ] {
            match clone_child(flag) {
                Err(-1) => {}
                Ok(child) => {
                    release_clone_child(child);
                    return Err("an unprivileged clone created a namespace without CAP_SYS_ADMIN");
                }
                Err(_) => return Err("unprivileged clone(CLONE_NEW*): want -EPERM"),
            }
        }
        // CLONE_NEWTIME is for clone3 alone: `abi_timens_tests`.
        match clone_child(CLONE_NEWUSER | CLONE_NEWNS | CLONE_NEWUTS) {
            Ok(child) => {
                release_clone_child(child);
                Ok(())
            }
            Err(_) => Err("clone(CLONE_NEWUSER|CLONE_NEWNS|CLONE_NEWUTS) was refused"),
        }
    })
}
#[cfg(all(feature = "container", target_arch = "x86_64"))]
kernel_test_in!(
    "syscall_abi/userns-clone-caps",
    smoke_abi_caps_clone_new_namespaces_need_sys_admin
);

fn smoke_abi_caps_unshare_einval_precedes_eperm() -> TestResult {
    with_setup(|| {
        // `check_unshare_flags` runs before the capability check, so an
        // unsupported bit is -EINVAL even unprivileged — and, importantly,
        // leaves the caller's namespaces untouched either way.
        drop_all_caps();
        match call(Syscall::Unshare.raw(), a0(1 << 62)) {
            Some(-22) => Ok(()),
            Some(-1) => Err("unshare checked the capability before validating its flags"),
            _ => Err("unshare(unsupported flag): want -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_unshare_einval_precedes_eperm);

/// A build without the namespace bundle gives CLONE_NEWTIME Linux's
/// CONFIG_TIME_NS=n answer (`copy_time_ns` -> -EINVAL): a runtime probing for
/// time isolation must not conclude it exists. Order matches Linux: the
/// CAP_SYS_ADMIN gate in `unshare_nsproxy_namespaces`/`copy_namespaces` runs
/// first, so an unprivileged caller without CLONE_NEWUSER sees -EPERM, while
/// CLONE_NEWUSER|CLONE_NEWTIME (capable in the new user namespace) and a
/// privileged caller see -EINVAL and nothing changes.
#[cfg(not(feature = "container"))]
fn smoke_abi_caps_newtime_is_einval_not_silent_success() -> TestResult {
    with_setup(|| {
        const CLONE_NEWTIME: u64 = 0x0000_0080;
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        // Privileged: past the capability gate, refused by copy_time_ns.
        match call(Syscall::Unshare.raw(), a0(CLONE_NEWTIME)) {
            Some(-22) => {}
            Some(0) => return Err("unshare(CLONE_NEWTIME) silently succeeded"),
            _ => return Err("privileged unshare(CLONE_NEWTIME): want -EINVAL"),
        }
        drop_all_caps();
        match call(Syscall::Unshare.raw(), a0(CLONE_NEWTIME)) {
            Some(-1) => {}
            _ => return Err("unprivileged unshare(CLONE_NEWTIME): want -EPERM"),
        }
        match call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER | CLONE_NEWTIME)) {
            Some(-22) => Ok(()),
            Some(0) => Err("unshare(CLONE_NEWUSER|CLONE_NEWTIME) silently succeeded"),
            _ => Err("unshare(CLONE_NEWUSER|CLONE_NEWTIME): want -EINVAL"),
        }
    })
}
#[cfg(not(feature = "container"))]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_newtime_is_einval_not_silent_success
);

fn smoke_abi_caps_setns_ebadf_precedes_eperm() -> TestResult {
    with_setup(|| {
        // `validate_nsset`'s CAP_SYS_ADMIN check runs after the descriptor
        // is resolved, so a bad fd is -EBADF regardless of privilege.
        drop_all_caps();
        match call(Syscall::Setns.raw(), a1(4242, 0)) {
            Some(-9) => Ok(()),
            Some(-1) => Err("setns checked the capability before the descriptor"),
            _ => Err("setns(bad fd): want -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_setns_ebadf_precedes_eperm);

/// `SYSCALL_DEFINE2(setns)` settles both -EINVAL cases before any capability
/// test runs:
///
///     if (proc_ns_file(fd_file(f))) {
///             ns = get_proc_ns(file_inode(fd_file(f)));
///             if (flags && (ns->ns_type != flags))
///                     err = -EINVAL;
///             ...
///     } else {
///             err = -EINVAL;
///     }
///     if (err)
///             goto out;
///     err = prepare_nsset(flags, &nsset);   /* ... then install() checks caps */
///
/// NARF tested CAP_SYS_ADMIN immediately after -EBADF, so an unprivileged
/// caller passing an ordinary file descriptor was told its PRIVILEGES were
/// wrong when its ARGUMENT was. A runtime probing whether a namespace type is
/// supported reads EPERM as "retry as root" and EINVAL as "unsupported";
/// swapping them sends it down the wrong path entirely.
///
/// The privileged arm is the control: it reaches the same -EINVAL, which is
/// what shows the ordering — not the capability — is what changed.
fn smoke_abi_caps_setns_einval_precedes_eperm() -> TestResult {
    with_setup(|| {
        // fd 1 is open but is not a namespace file, so it takes the `else`
        // branch's -EINVAL.
        drop_all_caps();
        match call(Syscall::Setns.raw(), a1(1, 0)) {
            Some(-22) => {}
            Some(-1) => return Err("setns checked the capability before the descriptor kind"),
            _ => return Err("setns(non-namespace fd, unprivileged): want -EINVAL"),
        }
        // Same answer with full privilege — the fd, not the credential, is
        // what makes this EINVAL.
        set_caps(!0, !0);
        match call(Syscall::Setns.raw(), a1(1, 0)) {
            Some(-22) => Ok(()),
            _ => Err("setns(non-namespace fd, privileged): want -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_caps_setns_einval_precedes_eperm);

/// `userns_install` refuses to re-enter the namespace the caller is already
/// in, and the comment above it says why:
///
///     /* Don't allow gaining capabilities by reentering
///      * the same user namespace.
///      */
///     if (user_ns == current_user_ns())
///             return -EINVAL;
///
/// That is a security rule, not tidiness. The function ends in
/// `set_cred_user_ns`, which grants a FULL capability set — so without this
/// check a task that had dropped its capabilities could get every one of them
/// back by re-entering its own user namespace, which it can always open a
/// descriptor to.
///
/// The wrong-type arm below shares the fixture and pins the other -EINVAL:
/// `flags && ns->ns_type != flags`, also decided before any capability test.
#[cfg(feature = "container")]
fn smoke_abi_caps_setns_user_ns_reentry_is_einval() -> TestResult {
    with_setup(|| {
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const CLONE_NEWUTS: u64 = 0x0400_0000;
        let path = b"/proc/self/ns/user\0";
        let fd = match call_open(path.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open of /proc/self/ns/user failed"),
        };
        // Wrong type for this fd: -EINVAL, and reached without privilege.
        drop_all_caps();
        if call(Syscall::Setns.raw(), a1(fd, CLONE_NEWUTS)) != Some(-22) {
            return Err("setns(user ns fd, CLONE_NEWUTS) was not -EINVAL");
        }
        // Right type, but it is the namespace the caller is already in.
        // Privileged, so a surviving capability check cannot be what answers.
        set_caps(!0, !0);
        match call(Syscall::Setns.raw(), a1(fd, CLONE_NEWUSER)) {
            Some(-22) => Ok(()),
            Some(0) => Err("setns re-entered the caller's own user namespace"),
            _ => Err("setns(own user ns): want -EINVAL"),
        }
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_setns_user_ns_reentry_is_einval
);

fn smoke_abi_caps_setpriority_foreign_uid_is_eperm() -> TestResult {
    with_setup(|| {
        // `set_one_prio_perm`: the caller's EFFECTIVE uid must match the
        // target's real OR effective uid, else CAP_SYS_NICE, else -EPERM.
        // Move the caller's euid away from the target's (both are the same
        // task here, so change euid and leave the target row at 0).
        const OTHER: u64 = 0xC201;
        crate::task::release_task(OTHER);
        let _t = crate::task::Task::new_registered(OTHER, OTHER);
        crate::handlers::register_task_to_pid(OTHER, OTHER);
        crate::handlers::register_pid_task_mapping(OTHER, OTHER);
        crate::handlers::__test_set_uidgid_euid(OTHER, 4242);
        drop_all_caps();
        let r = call(Syscall::Setpriority.raw(), a2(0, OTHER, 5));
        crate::task::release_task(OTHER);
        match r {
            Some(-1) => Ok(()),
            Some(0) => Err("an unprivileged task reniced a process it does not own"),
            _ => Err("setpriority on a foreign uid: want -EPERM"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_setpriority_foreign_uid_is_eperm
);

fn smoke_abi_caps_setpriority_reduction_is_eacces_not_eperm() -> TestResult {
    with_setup(|| {
        // The second, DIFFERENT arm: the process is yours, but making it
        // more favourable needs CAP_SYS_NICE (or RLIMIT_NICE headroom,
        // whose Linux default is 0).
        //
        // -EPERM means "not your process"; -EACCES means "yours, but you
        // may not raise its priority". renice reports them differently, so
        // collapsing them sends a user after the wrong problem.
        drop_all_caps();
        match call(Syscall::Setpriority.raw(), a2(0, 0, (-5i64) as u64)) {
            Some(-13) => {}
            Some(-1) => return Err("a nice REDUCTION reported EPERM; Linux uses EACCES"),
            Some(0) => return Err("an unprivileged task lowered its own nice value"),
            _ => return Err("unprivileged nice reduction: want -EACCES"),
        }
        // Raising nice (less favourable) is always allowed.
        match call(Syscall::Setpriority.raw(), a2(0, 0, 5)) {
            Some(0) => Ok(()),
            _ => Err("raising nice should not need a capability"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_setpriority_reduction_is_eacces_not_eperm
);

fn smoke_abi_caps_setpriority_sys_nice_permits_reduction() -> TestResult {
    with_setup(|| {
        set_caps(CAP_SYS_NICE_BIT, CAP_SYS_NICE_BIT);
        match call(Syscall::Setpriority.raw(), a2(0, 0, (-5i64) as u64)) {
            Some(0) => Ok(()),
            _ => Err("CAP_SYS_NICE should permit a nice reduction"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_caps_setpriority_sys_nice_permits_reduction
);

// ── /proc/sys/kernel/hostname is the UTS namespace, not a copy of it ──
//
// Linux's `proc_do_uts_string` resolves `current->nsproxy->uts_ns`, so the
// sysctl file and `sethostname(2)`/`gethostname(2)` are the same bytes.
// NARF kept a separate `String` in `narf-filesystem`, so a write through one
// was invisible to the other and each read back its own value.
//
// Driven through the real file, not the procfs registry, so it covers the
// path a `hostname` binary actually takes.
//
// Linux ref: kernel/utsname_sysctl.c proc_do_uts_string.
fn smoke_abi_creds_proc_hostname_is_uts_namespace() -> TestResult {
    with_setup(|| {
        const PATH: &[u8] = b"/proc/sys/kernel/hostname\0";

        fn gethostname_now() -> Option<alloc::string::String> {
            let mut buf = [0u8; 128];
            let n = call(
                Syscall::GetHostname.raw(),
                a1(buf.as_mut_ptr() as u64, buf.len() as u64),
            )?;
            if n < 0 {
                return None;
            }
            let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            Some(alloc::string::String::from_utf8_lossy(&buf[..end]).into_owned())
        }

        fn proc_read() -> Option<alloc::string::String> {
            let fd = call_open(PATH.as_ptr() as u64, 0)?;
            if fd < 0 {
                return None;
            }
            let mut buf = [0u8; 128];
            let n = call(
                Syscall::Read.raw(),
                a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
            )?;
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            if n < 0 {
                return None;
            }
            let s = alloc::string::String::from_utf8_lossy(&buf[..n as usize]);
            Some(s.trim().into())
        }

        fn proc_write(v: &[u8]) -> Option<i64> {
            let fd = call_open(PATH.as_ptr() as u64, 1)?; // O_WRONLY
            if fd < 0 {
                return Some(fd);
            }
            let n = call(
                Syscall::Write.raw(),
                a2(fd as u64, v.as_ptr() as u64, v.len() as u64),
            )?;
            let _ = call(Syscall::Close.raw(), a0(fd as u64));
            Some(n)
        }

        let original = gethostname_now().ok_or("gethostname failed")?;

        // A write through /proc must be what gethostname(2) reports.
        let wrote = proc_write(b"procfs-host\n").ok_or("writing the sysctl file failed")?;
        let via_syscall = gethostname_now().ok_or("gethostname failed after the procfs write")?;

        // ...and a write through sethostname(2) must be what /proc reports.
        let name = b"syscall-host";
        let set = call(
            Syscall::SetHostname.raw(),
            a1(name.as_ptr() as u64, name.len() as u64),
        );
        let via_proc = proc_read().ok_or("reading the sysctl file failed")?;

        // Restore whatever was there before.
        let _ = call(
            Syscall::SetHostname.raw(),
            a1(original.as_ptr() as u64, original.len() as u64),
        );

        if wrote < 0 {
            return Err("write to /proc/sys/kernel/hostname was rejected");
        }
        if via_syscall != "procfs-host" {
            return Err("gethostname(2) did not see a write made through /proc/sys");
        }
        if set != Some(0) {
            return Err("sethostname failed");
        }
        if via_proc != "syscall-host" {
            return Err("/proc/sys/kernel/hostname did not see a sethostname(2) write");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_creds_proc_hostname_is_uts_namespace
);

/// Linux keeps kuids/kgids across set_cred_user_ns and maps only the ABI.
#[cfg(feature = "container")]
fn smoke_abi_userns_preserves_identity_across_mapping() -> TestResult {
    with_setup(|| {
        let groups = [1000u32, 2000];
        if call(Syscall::Setgroups.raw(), a1(2, groups.as_ptr() as u64)) != Some(0)
            || call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0)
            || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
            || call(Syscall::Unshare.raw(), a0(0x1000_0000)) != Some(0)
        {
            return Err("identity regression setup failed");
        }
        for syscall in [
            Syscall::GetUid,
            Syscall::Geteuid,
            Syscall::GetGid,
            Syscall::Getegid,
        ] {
            if call(syscall.raw(), a0(0)) != Some(65534) {
                return Err("unmapped credential was not reported as overflow");
            }
        }
        let cred = crate::handlers::current_ucred();
        if cred.uid != 1000 || cred.gid != 1000 || crate::handlers::current_groups() != groups {
            return Err("unshare changed the underlying host identity");
        }
        let ns = crate::namespaces::current_user_ns(FAKE_TASK);
        let uid_map = [crate::namespaces::IdMapEntry {
            inner_start: 42,
            outer_start: 1000,
            count: 1,
        }];
        let gid_map = [crate::namespaces::IdMapEntry {
            inner_start: 43,
            outer_start: 1000,
            count: 1,
        }];
        ns.write_uid_map(uid_map.to_vec())
            .map_err(|_| "uid map setup failed")?;
        ns.write_gid_map(gid_map.to_vec())
            .map_err(|_| "gid map setup failed")?;
        if call(Syscall::GetUid.raw(), a0(0)) != Some(42)
            || call(Syscall::Geteuid.raw(), a0(0)) != Some(42)
            || call(Syscall::GetGid.raw(), a0(0)) != Some(43)
            || call(Syscall::Getegid.raw(), a0(0)) != Some(43)
        {
            return Err("mapping did not change the visible credential IDs");
        }
        let mut res = [0u32; 3];
        for (syscall, expected) in [(Syscall::Getresuid, 42), (Syscall::Getresgid, 43)] {
            if call(
                syscall.raw(),
                a2(
                    res.as_mut_ptr() as u64,
                    res.as_mut_ptr().wrapping_add(1) as u64,
                    res.as_mut_ptr().wrapping_add(2) as u64,
                ),
            ) != Some(0)
                || res != [expected; 3]
            {
                return Err("saved credentials did not survive namespace creation");
            }
        }
        let mut reported_groups = [0u32; 2];
        if call(
            Syscall::Getgroups.raw(),
            a1(2, reported_groups.as_mut_ptr() as u64),
        ) != Some(2)
            || reported_groups != [43, 65534]
        {
            return Err("supplementary groups did not retain their host identity");
        }
        if call(Syscall::SetUid.raw(), a0(42)) != Some(0)
            || call(Syscall::SetGid.raw(), a0(43)) != Some(0)
            || call(Syscall::SetUid.raw(), a0(1000)) != Some(-22)
            || call(Syscall::SetGid.raw(), a0(1000)) != Some(-22)
            || call(Syscall::Setfsuid.raw(), a0(u32::MAX as u64)) != Some(42)
            || call(Syscall::Setfsgid.raw(), a0(u32::MAX as u64)) != Some(43)
        {
            return Err("credential setters did not translate mapped IDs");
        }
        let cred = crate::handlers::current_ucred();
        if cred.uid != 1000 || cred.gid != 1000 {
            return Err("setuid/setgid stored namespace IDs as host IDs");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/userns",
    smoke_abi_userns_preserves_identity_across_mapping
);

#[cfg(feature = "container")]
fn with_userns_proc(body: impl FnOnce(&str) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        narf_filesystem::procfs::install_ns_proc_hooks(
            crate::handlers::proc_ns_readlink,
            crate::handlers::proc_ns_mountinfo,
            crate::handlers::proc_ns_idmap_open,
            crate::handlers::proc_ns_idmap_owners,
        );
        let base = alloc::format!("/proc_userns_fd_{}", FAKE_TASK);
        let mount = registry()
            .mount(
                &bootstrap_mount_authority(),
                &base,
                narf_filesystem::procfs::ProcFs,
            )
            .map_err(|_| "procfs mount failed")?;
        let result = body(&base);
        let _ = registry().unmount(&mount, &base);
        result
    })
}

/// proc_id_map_open pins the namespace, not the task's changing nsproxy.
#[cfg(feature = "container")]
fn smoke_abi_userns_map_fd_pins_namespace() -> TestResult {
    with_userns_proc(|base| {
        let path = alloc::format!("{}/{}/uid_map\0", base, FAKE_TASK);
        let fd = call_open(path.as_ptr() as u64, 2)
            .filter(|fd| *fd >= 0)
            .ok_or("could not open initial uid_map")?;
        if call(Syscall::Unshare.raw(), a0(0x1000_0000)) != Some(0) {
            return Err("unshare failed");
        }
        let map = b"0 0 1\n";
        let wrote = call(
            Syscall::Write.raw(),
            a2(fd as u64, map.as_ptr() as u64, map.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        if wrote != Some(-1) {
            return Err("an old fd wrote the task's newly created namespace");
        }
        if crate::namespaces::current_user_ns(FAKE_TASK).uid_is_mapped(0) {
            return Err("old namespace fd installed a map in the new namespace");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!("syscall_abi/userns", smoke_abi_userns_map_fd_pins_namespace);

/// map_write rejects nonzero file positions before consuming the map slot.
#[cfg(feature = "container")]
fn smoke_abi_userns_map_write_checks_offset() -> TestResult {
    with_userns_proc(|base| {
        if call(Syscall::Unshare.raw(), a0(0x1000_0000)) != Some(0) {
            return Err("unshare failed");
        }
        let path = alloc::format!("{}/{}/uid_map\0", base, FAKE_TASK);
        let fd = call_open(path.as_ptr() as u64, 2)
            .filter(|fd| *fd >= 0)
            .ok_or("could not open uid_map")?;
        let map = b"0 0 1\n";
        let result = call(
            Syscall::Pwrite64.raw(),
            a3(fd as u64, map.as_ptr() as u64, map.len() as u64, 1),
        );
        let wrote = call(
            Syscall::Write.raw(),
            a2(fd as u64, map.as_ptr() as u64, map.len() as u64),
        );
        let again = call(
            Syscall::Write.raw(),
            a2(fd as u64, map.as_ptr() as u64, map.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        if result != Some(-22) || wrote != Some(map.len() as i64) || again != Some(-22) {
            return Err("uid_map did not enforce offset zero without consuming the map slot");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/userns",
    smoke_abi_userns_map_write_checks_offset
);

/// Map permissions use the opener's immutable credentials (file->f_cred).
#[cfg(feature = "container")]
fn smoke_abi_userns_map_fd_captures_opener_caps() -> TestResult {
    with_userns_proc(|base| {
        if call(Syscall::Unshare.raw(), a0(0x1000_0000)) != Some(0) {
            return Err("unshare failed");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, 0, !0);
        let path = alloc::format!("{}/{}/uid_map\0", base, FAKE_TASK);
        let fd = call_open(path.as_ptr() as u64, 1)
            .filter(|fd| *fd >= 0)
            .ok_or("uid_map open without effective caps failed")?;
        let groups = alloc::format!("{}/{}/setgroups\0", base, FAKE_TASK);
        if call_open(groups.as_ptr() as u64, 1) != Some(-13) {
            return Err("writable setgroups open did not require CAP_SYS_ADMIN");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, !0, !0);
        let map = b"0 0 1\n";
        let wrote = call(
            Syscall::Write.raw(),
            a2(fd as u64, map.as_ptr() as u64, map.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        if wrote != Some(-1) {
            return Err("map fd gained authority after its opener raised capabilities");
        }
        let fd = call_open(path.as_ptr() as u64, 1)
            .filter(|fd| *fd >= 0)
            .ok_or("privileged uid_map open failed")?;
        crate::handlers::__test_set_caps(FAKE_TASK, 0, !0);
        let wrote = call(
            Syscall::Write.raw(),
            a2(fd as u64, map.as_ptr() as u64, map.len() as u64),
        );
        let _ = call(Syscall::Close.raw(), a0(fd as u64));
        if wrote != Some(6) {
            return Err("self map lost its opener's authority after a capability drop");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/userns",
    smoke_abi_userns_map_fd_captures_opener_caps
);

/// Write `bytes` to `/proc/self/<file>` the way CPython's
/// `open(path, "w").write(s)` does when `flags` carries O_CREAT|O_TRUNC:
/// openat(flags, 0666), fstat, lseek(0, SEEK_CUR), write, close. With plain
/// `O_WRONLY` it is util-linux `unshare`'s `map_id` / `setgroups_control`.
#[cfg(feature = "container")]
fn proc_self_idmap_write(file: &str, bytes: &[u8], flags: u64) -> Result<(), &'static str> {
    use core::fmt::Write as _;
    const O_CLOEXEC: u64 = 0o2_000_000;
    const SEEK_CUR: u64 = 1;
    let path = alloc::format!("/proc/self/{}\0", file);
    let open = call(
        Syscall::Openat.raw(),
        a3(AT_FDCWD, path.as_ptr() as u64, flags | O_CLOEXEC, 0o666),
    );
    let fd = match open {
        Some(fd) if fd >= 0 => fd as u64,
        other => {
            let _ = writeln!(
                narf_console::Writer,
                "userns-idmap: open(/proc/self/{file}, {flags:#o}) = {other:?}"
            );
            return Err("open of a /proc/self id-map file failed");
        }
    };
    let mut sb = [0u8; STAT_SIZE];
    let _ = call(Syscall::Fstat.raw(), a1(fd, sb.as_mut_ptr() as u64));
    let _ = call(Syscall::Lseek.raw(), a2(fd, 0, SEEK_CUR));
    let wrote = call(
        Syscall::Write.raw(),
        a2(fd, bytes.as_ptr() as u64, bytes.len() as u64),
    );
    let _ = call(Syscall::Close.raw(), a0(fd));
    if wrote == Some(bytes.len() as i64) {
        return Ok(());
    }
    let _ = writeln!(
        narf_console::Writer,
        "userns-idmap: write(/proc/self/{file}) through a {flags:#o} open = {wrote:?}"
    );
    Err("write to a /proc/self id-map file failed")
}

/// Wire the procfs hooks an id-map case needs and check the real `/proc` is
/// there to write through.
#[cfg(feature = "container")]
fn install_idmap_proc_hooks() -> Result<(), &'static str> {
    narf_filesystem::procfs::install_ns_proc_hooks(
        crate::handlers::proc_ns_readlink,
        crate::handlers::proc_ns_mountinfo,
        crate::handlers::proc_ns_idmap_open,
        crate::handlers::proc_ns_idmap_owners,
    );
    if !registry().list().iter().any(|mount| mount == "/proc") {
        return Err("/proc is not mounted in the test image");
    }
    Ok(())
}

/// Python's `open(path, "w")` and a shell `>` redirect open with
/// `O_WRONLY | O_CREAT | O_TRUNC`, and that is how most tools write
/// `/proc/<pid>/{setgroups,gid_map,uid_map}`. Linux accepts it: the files
/// exist, so O_CREAT creates nothing, and O_TRUNC goes `do_open` →
/// `handle_truncate` → `do_truncate` → `notify_change` → `proc_setattr`,
/// which refuses only a mode change (`if (attr->ia_valid & ATTR_MODE)
/// return -EPERM;`) and otherwise just copies the attributes. The write
/// that follows is an ordinary `map_write` / `proc_setgroups_write`.
///
/// Runs the CPython sequence through the real `/proc` for a rootless
/// identity mapping, and again one user namespace deeper: a nested
/// namespace's owner maps the same id it holds in its parent
/// (`new_idmap_permitted`'s one-id arm, with `make_kuid(ns->parent, id)`
/// resolving through the parent's map).
#[cfg(feature = "container")]
fn smoke_abi_userns_idmap_writes_through_truncating_open() -> TestResult {
    with_setup(|| {
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const TRUNCATING: u64 = 0o1 | 0o100 | 0o1000; // O_WRONLY|O_CREAT|O_TRUNC
        install_idmap_proc_hooks()?;
        if call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0)
            || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
        {
            return Err("could not drop the test task to host uid/gid 1000");
        }
        for level in 1..=2u32 {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
                return Err("unprivileged unshare(CLONE_NEWUSER) failed");
            }
            proc_self_idmap_write("setgroups", b"deny", TRUNCATING)?;
            proc_self_idmap_write("gid_map", b"1000 1000 1\n", TRUNCATING)?;
            proc_self_idmap_write("uid_map", b"1000 1000 1\n", TRUNCATING)?;
            let ns = crate::namespaces::current_user_ns(FAKE_TASK);
            if ns.level() != level {
                return Err("unshare(CLONE_NEWUSER) did not nest under the previous namespace");
            }
            if ns.translate_uid_to_host(1000) != 1000 || ns.translate_gid_to_host(1000) != 1000 {
                return Err("the identity maps were not installed");
            }
            if ns.may_setgroups() {
                return Err("setgroups was not denied");
            }
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/userns-idmap",
    smoke_abi_userns_idmap_writes_through_truncating_open
);

/// The same nested identity mapping, in the shape Chromium's sandbox probe
/// ran under: `unshare -U --map-user=1000 --map-group=1000 -p -n -f` (an
/// outer user + PID + net namespace, mapped by util-linux with plain
/// O_WRONLY writes, uid_map first), then the command — pid 1 of the new PID
/// namespace — unshares a nested user namespace and writes its maps through
/// `open(path, "w")`. `/proc/self` there names the writer by its
/// in-namespace pid, which procfs must translate back to the writer itself
/// (`proc_self_get_link` → `task_tgid_nr_ns(current, ns)` → `proc_pid_lookup`).
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn smoke_abi_userns_idmap_nested_under_a_pid_namespace() -> TestResult {
    with_setup(|| {
        const CLONE_NEWUSER: u64 = 0x1000_0000;
        const CLONE_NEWPID: u64 = 0x2000_0000;
        const CLONE_NEWNET: u64 = 0x4000_0000;
        const PLAIN: u64 = 0o1; // O_WRONLY
        const TRUNCATING: u64 = 0o1 | 0o100 | 0o1000; // O_WRONLY|O_CREAT|O_TRUNC
        install_idmap_proc_hooks()?;
        // The boot wiring installs procfs's PID-namespace translation; the
        // kernel-test image does not, so install the production hooks here.
        let saved = narf_filesystem::procfs::__test_pidns_hooks_snapshot();
        narf_filesystem::procfs::install_proc_pidns_hooks(
            crate::handlers::proc_current_outer_pid,
            crate::handlers::proc_pid_resolve,
            crate::handlers::proc_pid_report,
            crate::handlers::proc_current_tid,
        );
        let result = (|| {
            install_test_address_space()?;
            narf_scheduler::__reset_queues_for_test();
            if call(Syscall::Setresgid.raw(), a2(1000, 1000, 1000)) != Some(0)
                || call(Syscall::Setresuid.raw(), a2(1000, 1000, 1000)) != Some(0)
            {
                return Err("could not drop the test task to host uid/gid 1000");
            }
            if call(
                Syscall::Unshare.raw(),
                a0(CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET),
            ) != Some(0)
            {
                return Err("unshare(CLONE_NEWUSER|CLONE_NEWPID|CLONE_NEWNET) failed");
            }
            proc_self_idmap_write("uid_map", b"1000 1000 1", PLAIN)?;
            proc_self_idmap_write("setgroups", b"deny", PLAIN)?;
            proc_self_idmap_write("gid_map", b"1000 1000 1", PLAIN)?;
            let child = clone_child(0).map_err(|_| "fork into the new PID namespace failed")?;
            let nested = (|| {
                set_task(child);
                if call(Syscall::GetPid.raw(), a0(0)) != Some(1) {
                    return Err("the forked command is not pid 1 of its PID namespace");
                }
                if call(Syscall::Unshare.raw(), a0(CLONE_NEWUSER)) != Some(0) {
                    return Err("nested unshare(CLONE_NEWUSER) failed");
                }
                proc_self_idmap_write("setgroups", b"deny", TRUNCATING)?;
                proc_self_idmap_write("gid_map", b"1000 1000 1\n", TRUNCATING)?;
                proc_self_idmap_write("uid_map", b"1000 1000 1\n", TRUNCATING)?;
                let ns = crate::namespaces::current_user_ns(child);
                if ns.level() != 2 {
                    return Err("the nested user namespace is not two levels deep");
                }
                if ns.translate_uid_to_host(1000) != 1000 || ns.translate_gid_to_host(1000) != 1000
                {
                    return Err("the nested identity maps were not installed");
                }
                Ok(())
            })();
            release_clone_child(child);
            nested
        })();
        narf_filesystem::procfs::__test_pidns_hooks_restore(saved);
        result
    })
}
#[cfg(all(feature = "container", target_arch = "x86_64"))]
kernel_test_in!(
    "syscall_abi/userns-idmap",
    smoke_abi_userns_idmap_nested_under_a_pid_namespace
);

/// `kernel/user_namespace.c::proc_setgroups_write` checks only the request
/// against the namespace's state, never where the namespace sits:
///
///     if (setgroups_allowed) {
///             if (!(ns->flags & USERNS_SETGROUPS_ALLOWED))
///                     goto out_unlock;            /* -EPERM */
///     } else {
///             if (ns->gid_map.nr_extents != 0)
///                     goto out_unlock;            /* -EPERM */
///             ns->flags &= ~USERNS_SETGROUPS_ALLOWED;
///     }
///
/// so in the initial user namespace — identity gid_map, setgroups allowed —
/// writing `allow` succeeds (it changes nothing) and writing `deny` is
/// -EPERM. Who may write at all was decided at open: `proc_setgroups_open`
/// wants CAP_SYS_ADMIN over the namespace, which the harness task holds.
#[cfg(feature = "container")]
fn smoke_abi_userns_setgroups_write_in_the_initial_namespace() -> TestResult {
    with_setup(|| {
        const O_WRONLY: u64 = 0o1;
        install_idmap_proc_hooks()?;
        if !crate::namespaces::current_user_ns(FAKE_TASK).is_initial() {
            return Err("the harness task is not in the initial user namespace");
        }
        proc_self_idmap_write("setgroups", b"allow\n", O_WRONLY)
            .map_err(|_| "writing allow to the initial namespace's setgroups failed")?;
        if proc_self_idmap_write("setgroups", b"deny\n", O_WRONLY).is_ok() {
            return Err("the initial namespace's setgroups was denied after its gid_map");
        }
        if !crate::namespaces::current_user_ns(FAKE_TASK).setgroups_allowed() {
            return Err("setgroups is no longer allowed in the initial namespace");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/userns-idmap",
    smoke_abi_userns_setgroups_write_in_the_initial_namespace
);

/// `ns_stages.c` stage 4 (bubblewrap 0.13.1's namespace setup and
/// `pivot_root`), then scoped `openat2` walks from `/oldroot` into the
/// mounts below it: IN_ROOT, IN_ROOT|NO_MAGICLINKS, BENEATH succeed and
/// NO_XDEV alone refuses the crossing. Failed with EXDEV for every path on
/// another mount, which stopped Steam's bwrap from binding anything.
#[cfg(all(feature = "container", target_arch = "x86_64"))]
fn smoke_abi_openat2_scoped_walk_after_pivot_root() -> TestResult {
    with_bwrap_sandbox(BwrapBuild::ScopedWalk)
}
#[cfg(all(feature = "container", target_arch = "x86_64"))]
kernel_test_in!(
    "syscall_abi/userns-bwrap",
    smoke_abi_openat2_scoped_walk_after_pivot_root
);
