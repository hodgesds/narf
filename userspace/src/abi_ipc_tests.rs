// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — ipc group.
//!
//! Covers POSIX message queues (`mq_*`), System V semaphores / message
//! queues / shared memory (`sem* / msg* / shm*`), and the NARF-native
//! `shmem_*` registry surface. Shares the harness in
//! [`crate::abi_test_support`].
//!
//! Harness caveats that shape these tests:
//!   * The default fixture has no user address space. Focused System V shared
//!     memory tests install a fresh real `AddressSpace` for their duration so
//!     `shmat`/`shmdt` success and rollback paths are exercised.
//!   * `copy_to_user` / `copy_from_user` validate canonicality + length
//!     only (not user-vs-kernel range), so kernel-stack buffers round-trip
//!     fine — the side-table IPC objects (`sem*`, `msg*`, `mq_*`) exercise
//!     full positive paths.
//!   * The `narf_shmem` syscall vtable is installed by a `Stage::Subsys`
//!     initcall before the test phase runs, so `shmem_create` / `shmget`
//!     reach real frame backing.
#![allow(dead_code)] // errno/flag reference table + harness helpers

use crate::abi_test_support::*;
use alloc::sync::Arc;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, PhysAddr, Region, RegionPerms, VirtAddr};

// IPC flag bits (octal, matching the handlers).
const IPC_CREAT: u64 = 0o1000;
const IPC_EXCL: u64 = 0o2000;
const IPC_NOWAIT: u64 = 0o4000;
const IPC_RMID: u64 = 0;
const IPC_SET: u64 = 1;
const IPC_STAT: u64 = 2;
const IPC_INFO: u64 = 3;
const IPC_64: u64 = 0x100;
const SHM_RDONLY: u64 = 0o10000;
const SHM_RND: u64 = 0o20000;
const SHM_REMAP: u64 = 0o40000;
const SHM_EXEC: u64 = 0o100000;
const SHM_LOCK: u64 = 11;
const SHM_UNLOCK: u64 = 12;
const SHM_STAT: u64 = 13;
const SHM_INFO: u64 = 14;
const SHM_STAT_ANY: u64 = 15;
const SHM_LOCKED: u32 = 0o2000;
// shmget-only shmflg bits (include/uapi/linux/shm.h). SHM_HUGETLB shares its
// value with IPC_NOWAIT, which shmget never consults.
const SHM_HUGETLB: u64 = 0o4000;
const SHM_NORESERVE: u64 = 0o10000;
const SETVAL: u64 = 16;
const SETALL: u64 = 17;
const GETPID: u64 = 11;
const GETVAL: u64 = 12;
const GETNCNT: u64 = 14;
const GETZCNT: u64 = 15;
const SEM_STAT: u64 = 18;
const SEM_INFO: u64 = 19;
const SEM_STAT_ANY: u64 = 20;
const MSG_STAT: u64 = 11;
const MSG_INFO: u64 = 12;
const MSG_STAT_ANY: u64 = 13;
const IPCMNI_IDX_MASK: u64 = (1 << 15) - 1;
const MSG_NOERROR: u64 = 0o10000;
const MSG_COPY: u64 = 0o40000;
const SEM_UNDO: i16 = 0o10000;
const BAD_PTR: u64 = 0x0001_0000_0000_0000;

const O_CREAT: u64 = 0o100;
const O_EXCL: u64 = 0o200;
const O_RDWR: u64 = 0o2;
const O_RDONLY: u64 = 0;
const O_NONBLOCK: u64 = 0o4000;

static IPC_SHM_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);

fn lookup_ipc_shm_as() -> Option<Arc<AddressSpace>> {
    IPC_SHM_AS.lock().clone()
}

fn with_ipc_shm_as(
    body: impl FnOnce(&Arc<AddressSpace>) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    // SAFETY: kernel tests run after paging is enabled; the new root remains
    // owned by IPC_SHM_AS for the complete syscall sequence.
    let as_ref = match unsafe { AddressSpace::new_for_user() } {
        Ok(as_ref) => Arc::new(as_ref),
        Err(_) => return Err("failed to create shared-memory test address space"),
    };
    crate::tests::set_parent_as(&IPC_SHM_AS, Some(Arc::clone(&as_ref)));
    crate::handlers::install_address_space_lookup(lookup_ipc_shm_as);
    let result = body(&as_ref);
    crate::handlers::restore_address_space_lookup(None);
    crate::tests::set_parent_as(&IPC_SHM_AS, None);
    result
}

// ════════════════════════════════════════════════════════════════════
// POSIX message queues
// ════════════════════════════════════════════════════════════════════

// ── MqOpen ──────────────────────────────────────────────────────────
//
// mq_open(name, oflag, mode, attr). The Linux syscall ABI receives the leaf
// name after libc validates and strips the POSIX leading slash. arg0 is that
// NUL-terminated leaf and arg1 is oflag. O_CREAT with no attr → default
// 10 x 8192 queue; returns an fd.

fn smoke_abi_ipc_mq_open_pos() -> TestResult {
    with_setup(|| {
        let name = b"abi_mq_open_pos\0";
        // O_CREAT, no attr (arg3 = 0) → fresh queue, real fd >= 0.
        let r = call(
            Syscall::MqOpen.raw(),
            a1(name.as_ptr() as u64, O_CREAT | O_RDWR),
        );
        match r {
            Some(fd) if fd >= 0 => Ok(()),
            Some(_) => Err("mq_open O_CREAT returned a negative value"),
            None => Err("mq_open returned non-Ok status"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_open_pos);

fn smoke_abi_ipc_mq_open_neg() -> TestResult {
    with_setup(|| {
        // No O_CREAT and the name does not exist → ENOENT.
        let name = b"abi_mq_open_missing\0";
        match call(Syscall::MqOpen.raw(), a1(name.as_ptr() as u64, 0)) {
            Some(v) if v == ENOENT => Ok(()),
            other => {
                let _ = other;
                Err("mq_open of a missing name without O_CREAT must be ENOENT")
            }
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_open_neg);

// ── MqUnlink ────────────────────────────────────────────────────────

fn smoke_abi_ipc_mq_unlink_pos() -> TestResult {
    with_setup(|| {
        let name = b"abi_mq_unlink_pos\0";
        // Create then unlink the name → 0.
        let _ = call(
            Syscall::MqOpen.raw(),
            a1(name.as_ptr() as u64, O_CREAT | O_RDWR),
        );
        match call(Syscall::MqUnlink.raw(), a0(name.as_ptr() as u64)) {
            Some(0) => Ok(()),
            _ => Err("mq_unlink of an existing name should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_unlink_pos);

fn smoke_abi_ipc_mq_unlink_neg() -> TestResult {
    with_setup(|| {
        let name = b"abi_mq_unlink_missing\0";
        match call(Syscall::MqUnlink.raw(), a0(name.as_ptr() as u64)) {
            Some(v) if v == ENOENT => Ok(()),
            _ => Err("mq_unlink of a missing name must be ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_unlink_neg);

/// `mq_open`'s permission check is a full DAC decision, not `uid == 0`.
///
/// `do_mq_open` looks the name up and runs `inode_permission` against the
/// inode it found, so an existing queue is reached exactly as a file is:
/// owner bits, then group bits (`in_group_p`, which consults the whole
/// supplementary set), then other, with CAP_DAC_OVERRIDE as the bypass.
///
/// The backend instead built `Accessor::new(uid, gid)`, whose convenience
/// derivation is `dac_override: uid == 0` with an EMPTY group list. Three
/// consequences, each checked below: a uid-0 task that dropped
/// CAP_DAC_OVERRIDE still opened every queue in the namespace; a task
/// granted the capability at an ordinary uid could not open one it should
/// have; and a caller in the queue's GROUP was denied the group bits,
/// because the group it was in was not in the list.
fn smoke_abi_ipc_mq_open_dac_follows_capabilities_not_uid0() -> TestResult {
    with_setup(|| {
        const CAP_DAC_OVERRIDE: u32 = 1;
        let owner_only = b"abi_mq_dac_owner\0";

        // Owned by 1000:1000, mode 0600 — nothing for group or other.
        caps_and_ids(1000, 1000, &[]);
        match call(
            Syscall::MqOpen.raw(),
            a2(owner_only.as_ptr() as u64, O_CREAT | O_RDWR, 0o600),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("setup: creating a 0600 queue as uid 1000 failed"),
        }

        // uid 0 WITHOUT CAP_DAC_OVERRIDE: refused. Being root is not the
        // question Linux asks.
        caps_and_ids(0, 0, &[]);
        if call(
            Syscall::MqOpen.raw(),
            a1(owner_only.as_ptr() as u64, O_RDWR),
        ) != Some(EACCES)
        {
            return Err("uid 0 without CAP_DAC_OVERRIDE opened another user's 0600 queue");
        }

        // An ordinary uid WITH CAP_DAC_OVERRIDE: allowed.
        caps_and_ids(2000, 2000, &[CAP_DAC_OVERRIDE]);
        match call(
            Syscall::MqOpen.raw(),
            a1(owner_only.as_ptr() as u64, O_RDWR),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("CAP_DAC_OVERRIDE at a non-zero uid did not reach the queue"),
        }

        // Group bits via a SUPPLEMENTARY group. 0060 gives the group rw and
        // the owner nothing, so only the group path can succeed.
        let group_only = b"abi_mq_dac_group\0";
        // The create mode goes through `mode & ~umask`, and the fixture's
        // umask would strip the group's write bit before the check under
        // test ever runs.
        let saved_umask = call(Syscall::Umask.raw(), a0(0)).unwrap_or(0o022);
        caps_and_ids(1000, 500, &[]);
        match call(
            Syscall::MqOpen.raw(),
            a2(group_only.as_ptr() as u64, O_CREAT | O_RDWR, 0o060),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("setup: creating a 0060 queue failed"),
        }
        // uid 3000, primary gid 3000, supplementary group 500. `setgroups`
        // itself needs CAP_SETGID, so the group goes on while the task is
        // still privileged and the credentials drop afterwards — which is
        // the order a real daemon uses too.
        restore_ipc_privilege(FAKE_TASK);
        let groups: [u32; 1] = [500];
        if call(Syscall::Setgroups.raw(), a1(1, groups.as_ptr() as u64)) != Some(0) {
            return Err("setup: setgroups failed");
        }
        caps_and_ids(3000, 3000, &[]);
        match call(
            Syscall::MqOpen.raw(),
            a1(group_only.as_ptr() as u64, O_RDWR),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("a supplementary group member was denied the queue's group bits"),
        }

        restore_ipc_privilege(FAKE_TASK);
        let _ = call(Syscall::Umask.raw(), a0(saved_umask as u64));
        let _ = call(Syscall::MqUnlink.raw(), a0(owner_only.as_ptr() as u64));
        let _ = call(Syscall::MqUnlink.raw(), a0(group_only.as_ptr() as u64));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ipc_mq_open_dac_follows_capabilities_not_uid0
);

/// `mq_unlink` is `vfs_unlink` against a 01777 directory, so the rule is
/// `__check_sticky` — and its third arm is CAP_FOWNER.
///
/// ```text
/// if (vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, inode), fsuid)) return 0;
/// if (vfsuid_eq_kuid(i_uid_into_vfsuid(idmap, dir), fsuid)) return 0;
/// return !capable_wrt_inode_uidgid(idmap, inode, CAP_FOWNER);
/// ```
///
/// The old test was `uid != 0 && uid != queue.owner`, which is the first two
/// arms with the directory's owner written as a literal 0. CAP_FOWNER was
/// missing, so the capability that exists to let a backup or cleanup service
/// remove another user's file — the same authority that works on `/tmp` —
/// did not work on a message queue.
fn smoke_abi_ipc_mq_unlink_sticky_honours_cap_fowner() -> TestResult {
    with_setup(|| {
        const CAP_FOWNER: u32 = 3;
        let name = b"abi_mq_sticky\0";

        // Owned by 1000.
        caps_and_ids(1000, 1000, &[]);
        match call(
            Syscall::MqOpen.raw(),
            a2(name.as_ptr() as u64, O_CREAT | O_RDWR, 0o600),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("setup: queue create failed"),
        }

        // A different unprivileged uid: EPERM, the sticky errno (not EACCES,
        // which is what a failed directory-permission check would give —
        // 01777 means that check passes for everyone).
        caps_and_ids(2000, 2000, &[]);
        if call(Syscall::MqUnlink.raw(), a0(name.as_ptr() as u64)) != Some(EPERM) {
            return Err("a non-owner without CAP_FOWNER unlinked another user's queue");
        }

        // The same uid holding CAP_FOWNER: allowed.
        caps_and_ids(2000, 2000, &[CAP_FOWNER]);
        if call(Syscall::MqUnlink.raw(), a0(name.as_ptr() as u64)) != Some(0) {
            return Err("CAP_FOWNER did not satisfy the mqueue sticky check");
        }

        restore_ipc_privilege(FAKE_TASK);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ipc_mq_unlink_sticky_honours_cap_fowner
);

/// The harness task at `uid`:`gid` holding exactly the capabilities in
/// `caps`. Moving the ids alone would leave `Caps::boot()`'s full set in
/// place and every assertion would be answered by the privileged branch.
fn caps_and_ids(uid: u32, gid: u32, caps: &[u32]) {
    let mask = caps.iter().fold(0u64, |acc, c| acc | (1u64 << c));
    crate::handlers::__test_set_caps(FAKE_TASK, mask, mask);
    crate::handlers::__test_set_fsids(FAKE_TASK, uid, gid);
}

// ── #25 mq_notify si_pid ────────────────────────────────────────────
//
// When a message arrives at an empty queue with a registered SIGEV_SIGNAL
// notification, Linux (mqueue.c __do_notify) delivers the signal with
// si_code = SI_MESGQ, si_value = the registered sigev_value, and si_pid = the
// SENDER's pid in the RECEIVER's namespace — NOT 0. The old code raised a bare
// signal with no siginfo. A receiver R registers the notify; a distinct sender
// S sends; the queued siginfo for R must carry (SI_MESGQ, value, S's pid).
fn smoke_abi_ipc_mq_notify_si_pid() -> TestResult {
    with_setup(|| {
        const R_TASK: u64 = 0x7300_0000;
        const R_PID: u64 = 0x7300_1000;
        const S_TASK: u64 = 0x7300_0001;
        const S_PID: u64 = 0x7300_1001;
        const SIG: u64 = 40; // an RT signal, which queues
        const SI_MESGQ: i32 = -3;
        const VALUE: u64 = 0xDEAD_BEEF_0000_0042;
        let name = b"abi_mq_notify_sipid\0";

        // Register both tasks so task_to_pid_raw(S) == S_PID (the si_pid).
        for (t, p) in [(R_TASK, R_PID), (S_TASK, S_PID)] {
            crate::task::release_task(t);
            let _ = crate::task::Task::new_registered(t, p);
            crate::handlers::register_task_to_pid(t, p);
            crate::handlers::register_pid_task_mapping(p, t);
        }

        let result = (|| {
            // Receiver R: open the queue and register a SIGEV_SIGNAL notify.
            set_task(R_TASK);
            let fd_r = open_mq(name)?;
            let mut sigevent = [0u8; 64];
            sigevent[0..8].copy_from_slice(&VALUE.to_ne_bytes());
            sigevent[8..12].copy_from_slice(&(SIG as i32).to_ne_bytes());
            sigevent[12..16].copy_from_slice(&0i32.to_ne_bytes()); // SIGEV_SIGNAL
            if call(Syscall::MqNotify.raw(), a1(fd_r, sigevent.as_ptr() as u64)) != Some(0) {
                return Err("mq_notify(SIGEV_SIGNAL) did not succeed");
            }

            // Sender S: open the same queue and send one message.
            set_task(S_TASK);
            let fd_s = open_mq(name)?;
            let payload = b"ping";
            if call(
                Syscall::MqTimedsend.raw(),
                a3(fd_s, payload.as_ptr() as u64, payload.len() as u64, 0),
            ) != Some(0)
            {
                return Err("mq_timedsend into the empty queue did not succeed");
            }

            // The notification is process-directed (Linux kill_pid_info with
            // PIDTYPE_TGID), so it is queued on the receiver's shared set, and
            // the siginfo must name the sender.
            match crate::handlers::take_sigqueue_info(
                crate::handlers::shared_pending_key(R_TASK),
                SIG as u32,
            ) {
                Some((code, value, si_pid)) => {
                    if code != SI_MESGQ {
                        Err("mq notify siginfo si_code was not SI_MESGQ")
                    } else if value != VALUE {
                        Err("mq notify siginfo si_value was not the registered sigev_value")
                    } else if si_pid as u64 != S_PID {
                        Err("mq notify si_pid was not the sender's pid (0/unset means no siginfo was stored)")
                    } else {
                        Ok(())
                    }
                }
                None => Err("mq notify stored NO siginfo — si_pid would read 0 (the #25 bug)"),
            }
        })();
        set_task(FAKE_TASK);
        let _ = call(Syscall::MqUnlink.raw(), a0(name.as_ptr() as u64));
        for t in [R_TASK, S_TASK] {
            crate::task::release_task(t);
        }
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_notify_si_pid);

/// Open a fresh queue and return its fd (or Err string for the body).
fn open_mq(name: &[u8]) -> Result<u64, &'static str> {
    match call(
        Syscall::MqOpen.raw(),
        a1(name.as_ptr() as u64, O_CREAT | O_RDWR),
    ) {
        Some(fd) if fd >= 0 => Ok(fd as u64),
        _ => Err("setup: mq_open O_CREAT failed"),
    }
}

// ── MqTimedsend ─────────────────────────────────────────────────────
//
// mq_timedsend(mqd, msg_ptr, msg_len, msg_prio, timeout). A send into a
// fresh (non-full) queue returns 0.

fn smoke_abi_ipc_mq_timedsend_pos() -> TestResult {
    with_setup(|| {
        let fd = open_mq(b"abi_mq_send_pos\0")?;
        let payload = b"hello-mq";
        let r = call(
            Syscall::MqTimedsend.raw(),
            a3(fd, payload.as_ptr() as u64, payload.len() as u64, 0),
        );
        match r {
            Some(0) => Ok(()),
            _ => Err("mq_timedsend into an empty queue should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_timedsend_pos);

fn smoke_abi_ipc_mq_timedsend_neg() -> TestResult {
    with_setup(|| {
        // arg0 is not a valid mqd fd → EBADF.
        let payload = b"x";
        match call(
            Syscall::MqTimedsend.raw(),
            a3(4242, payload.as_ptr() as u64, payload.len() as u64, 0),
        ) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("mq_timedsend on a bad fd must be EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_timedsend_neg);

// ── MqTimedreceive ──────────────────────────────────────────────────
//
// mq_timedreceive(mqd, msg_ptr, msg_len, prio_ptr, timeout). The receive
// buffer must be >= mq_msgsize (8192 default). After a send, a receive
// returns the byte count.

fn smoke_abi_ipc_mq_timedreceive_pos() -> TestResult {
    with_setup(|| {
        let fd = open_mq(b"abi_mq_recv_pos\0")?;
        let payload = b"abcd";
        let s = call(
            Syscall::MqTimedsend.raw(),
            a3(fd, payload.as_ptr() as u64, payload.len() as u64, 7),
        );
        if s != Some(0) {
            return Err("setup: mq_timedsend failed");
        }
        // Receive buffer must be at least mq_msgsize (8192).
        let mut rbuf = alloc::vec![0u8; 8192];
        let r = call(
            Syscall::MqTimedreceive.raw(),
            a3(fd, rbuf.as_mut_ptr() as u64, rbuf.len() as u64, 0),
        );
        match r {
            Some(n) if n == payload.len() as i64 => {
                if &rbuf[..4] == payload {
                    Ok(())
                } else {
                    Err("mq_timedreceive returned wrong payload bytes")
                }
            }
            _ => Err("mq_timedreceive should return the message length"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_timedreceive_pos);

fn smoke_abi_ipc_mq_timedreceive_neg() -> TestResult {
    with_setup(|| {
        // Bad fd → EBADF (checked before any buffer math).
        let mut rbuf = alloc::vec![0u8; 8192];
        match call(
            Syscall::MqTimedreceive.raw(),
            a3(4242, rbuf.as_mut_ptr() as u64, rbuf.len() as u64, 0),
        ) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("mq_timedreceive on a bad fd must be EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_timedreceive_neg);

// ── MqGetsetattr ────────────────────────────────────────────────────
//
// mq_getsetattr(mqd, newattr_ptr, oldattr_ptr). With new=0 and a 64-byte
// old buffer, snapshots the queue attrs and returns 0.

fn smoke_abi_ipc_mq_getsetattr_pos() -> TestResult {
    with_setup(|| {
        let fd = open_mq(b"abi_mq_attr_pos\0")?;
        let mut oldattr = [0u8; 64];
        let r = call(
            Syscall::MqGetsetattr.raw(),
            a2(fd, 0, oldattr.as_mut_ptr() as u64),
        );
        if r != Some(0) {
            return Err("mq_getsetattr (get) should return 0");
        }
        // mq_maxmsg lives at bytes 8..16; default is 10.
        let maxmsg = i64::from_le_bytes(oldattr[8..16].try_into().unwrap());
        if maxmsg != 10 {
            return Err("mq_getsetattr old buffer mq_maxmsg should be the default 10");
        }
        if oldattr[32..].iter().any(|byte| *byte != 0) {
            return Err("mq_getsetattr did not zero the reserved fields");
        }
        let mut invalid = [0u8; 64];
        invalid[..8].copy_from_slice(&1i64.to_ne_bytes());
        if call(
            Syscall::MqGetsetattr.raw(),
            a2(fd, invalid.as_ptr() as u64, 0),
        ) != Some(EINVAL)
        {
            return Err("mq_getsetattr accepted flags other than O_NONBLOCK");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_getsetattr_pos);

fn smoke_abi_ipc_mq_getsetattr_neg() -> TestResult {
    with_setup(|| {
        let mut oldattr = [0u8; 64];
        match call(
            Syscall::MqGetsetattr.raw(),
            a2(4242, 0, oldattr.as_mut_ptr() as u64),
        ) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("mq_getsetattr on a bad fd must be EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_getsetattr_neg);

fn smoke_abi_ipc_mq_linux_descriptor_semantics() -> TestResult {
    with_setup(|| {
        const F_GETFD: u64 = 1;
        const FD_CLOEXEC: i64 = 1;
        let name = b"abi_mq_linux_fd\0";
        let fd = match call(
            Syscall::MqOpen.raw(),
            a1(name.as_ptr() as u64, O_CREAT | O_RDONLY | O_NONBLOCK),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("mq_open setup failed"),
        };
        if call(Syscall::Fcntl.raw(), a2(fd, F_GETFD, 0)) != Some(FD_CLOEXEC) {
            return Err("Linux requires mq_open descriptors to be FD_CLOEXEC");
        }
        let payload = b"read-only";
        if call(
            Syscall::MqTimedsend.raw(),
            a3(fd, payload.as_ptr() as u64, payload.len() as u64, 0),
        ) != Some(EBADF)
        {
            return Err("mq_timedsend accepted an O_RDONLY mqd");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_linux_descriptor_semantics);

fn smoke_abi_ipc_mq_priority_and_expired_timeout() -> TestResult {
    with_setup(|| {
        let fd = open_mq(b"abi_mq_timeout\0")?;
        let payload = b"priority";
        if call(
            Syscall::MqTimedsend.raw(),
            a3(fd, payload.as_ptr() as u64, payload.len() as u64, 32_768),
        ) != Some(EINVAL)
        {
            return Err("mq_timedsend accepted priority == MQ_PRIO_MAX");
        }
        let timeout = [0i64, 0];
        let mut receive = alloc::vec![0u8; 8192];
        let args = SyscallArgs {
            arg0: fd,
            arg1: receive.as_mut_ptr() as u64,
            arg2: receive.len() as u64,
            arg4: timeout.as_ptr() as u64,
            ..SyscallArgs::default()
        };
        if call(Syscall::MqTimedreceive.raw(), args) != Some(-110) {
            return Err("empty blocking mq_timedreceive ignored expired deadline");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_priority_and_expired_timeout);

fn smoke_abi_ipc_mq_notify_signal_once() -> TestResult {
    with_setup(|| {
        let fd = open_mq(b"abi_mq_notify\0")?;
        let mut event = [0u8; 64];
        event[8..12].copy_from_slice(&10i32.to_ne_bytes()); // SIGUSR1
        event[12..16].copy_from_slice(&0i32.to_ne_bytes()); // SIGEV_SIGNAL
        if call(Syscall::MqNotify.raw(), a1(fd, event.as_ptr() as u64)) != Some(0) {
            return Err("mq_notify SIGEV_SIGNAL registration failed");
        }
        let payload = b"wake";
        if call(
            Syscall::MqTimedsend.raw(),
            a3(fd, payload.as_ptr() as u64, payload.len() as u64, 0),
        ) != Some(0)
        {
            return Err("send after mq_notify failed");
        }
        if crate::handlers::signal_pending_bits(FAKE_TASK) & crate::handlers::sig_bit(10) == 0 {
            return Err("mq_notify did not queue its signal");
        }
        // Signal 0 is NOT a registration Linux accepts — `do_mq_notify`:
        //
        //     if (notification->sigev_notify == SIGEV_SIGNAL &&
        //         (!notification->sigev_signo ||
        //          !valid_signal(notification->sigev_signo)))
        //             return -EINVAL;
        //
        // This case asserted the opposite ("Linux's signal-zero
        // registration"), which the handler's `0..=64` range obliged.
        let zero_fd = open_mq(b"abi_mq_notify_zero\0")?;
        let mut zero_event = [0u8; 64];
        zero_event[12..16].copy_from_slice(&0i32.to_ne_bytes()); // SIGEV_SIGNAL
        if call(
            Syscall::MqNotify.raw(),
            a1(zero_fd, zero_event.as_ptr() as u64),
        ) != Some(EINVAL)
        {
            return Err("mq_notify with signal 0 must be EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mq_notify_signal_once);

// ════════════════════════════════════════════════════════════════════
// System V semaphores
// ════════════════════════════════════════════════════════════════════

/// semget a private set of `nsems` semaphores; return the id.
fn make_semset(nsems: u64) -> Result<u64, &'static str> {
    // key = IPC_PRIVATE (0) always allocates a fresh set.
    match call(Syscall::Semget.raw(), a2(0, nsems, IPC_CREAT)) {
        Some(id) if id >= 0 => Ok(id as u64),
        _ => Err("setup: semget IPC_PRIVATE failed"),
    }
}

// ── Semget ──────────────────────────────────────────────────────────

fn smoke_abi_ipc_semget_pos() -> TestResult {
    with_setup(|| {
        // IPC_PRIVATE, 2 sems, create → a non-negative Linux SysV id.
        match call(Syscall::Semget.raw(), a2(0, 2, IPC_CREAT)) {
            Some(id) if id >= 0 => Ok(()),
            _ => Err("semget IPC_PRIVATE should return a non-negative id"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semget_pos);

fn smoke_abi_ipc_semget_neg() -> TestResult {
    with_setup(|| {
        // nsems = 0 on a create → EINVAL.
        match call(Syscall::Semget.raw(), a2(0, 0, IPC_CREAT)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("semget with nsems=0 must be EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semget_neg);

#[cfg(feature = "kernel-test")]
fn smoke_abi_ipc_distinct_sem_sets_do_not_share_mutation_lock() -> TestResult {
    with_setup(|| {
        let locked = make_semset(1)?;
        let active = make_semset(1)?;
        if crate::sysvipc::__test_sem_sets_lock_independently(locked, active) != Some(true) {
            return Err("distinct semaphore sets did not own independent mutation locks");
        }
        if call(Syscall::Semctl.raw(), a3(active, 0, SETVAL, 3)) != Some(0)
            || call(Syscall::Semctl.raw(), a3(active, 0, GETVAL, 0)) != Some(3)
        {
            return Err("operation on independently locked semaphore set failed");
        }
        if call(Syscall::Semctl.raw(), a3(locked, 0, GETVAL, 0)) != Some(0) {
            return Err("unrelated semaphore set was modified");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_distinct_sem_sets_do_not_share_mutation_lock
);

// ── Semop ───────────────────────────────────────────────────────────
//
// semop(semid, sops, nsops). struct sembuf { u16 sem_num; i16 sem_op;
// i16 sem_flg; } = 6 bytes. A +1 op on sem 0 succeeds → 0.

fn smoke_abi_ipc_semop_pos() -> TestResult {
    with_setup(|| {
        let id = make_semset(1)?;
        // sembuf { sem_num=0, sem_op=+1, sem_flg=0 }
        let mut sop = [0u8; 6];
        sop[0..2].copy_from_slice(&0u16.to_le_bytes());
        sop[2..4].copy_from_slice(&1i16.to_le_bytes());
        match call(Syscall::Semop.raw(), a2(id, sop.as_ptr() as u64, 1)) {
            Some(0) => Ok(()),
            _ => Err("semop +1 on a fresh sem should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semop_pos);

fn smoke_abi_ipc_semop_neg() -> TestResult {
    with_setup(|| {
        let id = make_semset(1)?;
        // A -1 op on a zero-valued semaphore would block; non-blocking
        // handler returns EAGAIN.
        let mut sop = [0u8; 6];
        sop[0..2].copy_from_slice(&0u16.to_le_bytes());
        sop[2..4].copy_from_slice(&(-1i16).to_le_bytes());
        sop[4..6].copy_from_slice(&(IPC_NOWAIT as i16).to_le_bytes());
        match call(Syscall::Semop.raw(), a2(id, sop.as_ptr() as u64, 1)) {
            Some(v) if v == EAGAIN => Ok(()),
            _ => Err("semop IPC_NOWAIT -1 on a 0 sem must be EAGAIN"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semop_neg);

// A multi-sop semop is all-or-nothing across the sops array, accumulating
// repeated sem_num within the call (Linux atomic-block semantics). Set sem 0
// to 1, then submit {sem0 -1, sem0 -1}: the first -1 succeeds (1→0), the
// second would block, so the WHOLE op is rolled back — sem 0 stays 1.
fn smoke_abi_ipc_semop_atomic_rollback() -> TestResult {
    with_setup(|| {
        let id = make_semset(2)?;
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 1)) != Some(0) {
            return Err("setup: SETVAL sem0=1 failed");
        }
        // Two ops on the SAME sem_num: -1 then -1. Running value hits -1 on
        // the second, so the whole op must be EAGAIN with no net change.
        let mut sops = [0u8; 12];
        // sop0: sem_num=0, sem_op=-1
        sops[2..4].copy_from_slice(&(-1i16).to_le_bytes());
        sops[4..6].copy_from_slice(&(IPC_NOWAIT as i16).to_le_bytes());
        // sop1: sem_num=0, sem_op=-1
        sops[6..8].copy_from_slice(&0u16.to_le_bytes());
        sops[8..10].copy_from_slice(&(-1i16).to_le_bytes());
        sops[10..12].copy_from_slice(&(IPC_NOWAIT as i16).to_le_bytes());
        match call(Syscall::Semop.raw(), a2(id, sops.as_ptr() as u64, 2)) {
            Some(v) if v == EAGAIN => {}
            _ => return Err("blocking multi-sop semop must return EAGAIN"),
        }
        // Rollback must have restored sem 0 to 1 (not left it at 0).
        match call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) {
            Some(1) => Ok(()),
            _ => Err("failed multi-sop semop left a partial delta (rollback bug)"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semop_atomic_rollback);

// Linux checks SEMOPM before importing sops, but a non-null semtimedop timeout
// is imported by the wrapper before either check.
fn smoke_abi_ipc_semop_errno_order() -> TestResult {
    with_setup(|| {
        if call(Syscall::Semop.raw(), a2(u64::MAX, BAD_PTR, 501)) != Some(E2BIG) {
            return Err("semop nsops>SEMOPM must be E2BIG before sops/semid access");
        }
        if call(Syscall::Semop.raw(), a2(u64::MAX, BAD_PTR, 1)) != Some(EFAULT) {
            return Err("semop bad sops must be EFAULT before semid lookup");
        }
        if call(Syscall::Semop.raw(), a2(u64::MAX, BAD_PTR, 0)) != Some(EINVAL) {
            return Err("semop nsops=0 must be EINVAL before sops access");
        }
        if call(
            Syscall::Semtimedop.raw(),
            a3(u64::MAX, BAD_PTR, 501, BAD_PTR),
        ) != Some(EFAULT)
        {
            return Err("semtimedop must import timeout before the nsops E2BIG check");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semop_errno_order);

fn smoke_abi_ipc_sem_undo_allocation_errno_order() -> TestResult {
    with_setup(|| {
        let mut zero_undo = [0u8; 6];
        zero_undo[4..6].copy_from_slice(&SEM_UNDO.to_le_bytes());
        let valid = make_semset(1)?;
        crate::sysvipc::__test_fail_next_sem_undo_reserve();
        if call(
            Syscall::Semop.raw(),
            a2(987_654, zero_undo.as_ptr() as u64, 1),
        ) != Some(EINVAL)
        {
            return Err("invalid semid must precede SEM_UNDO allocation");
        }
        if call(
            Syscall::Semop.raw(),
            a2(valid, zero_undo.as_ptr() as u64, 1),
        ) != Some(ENOMEM)
        {
            return Err("zero SEM_UNDO operation must allocate before evaluation");
        }

        let invalid_member = make_semset(1)?;
        let mut out_of_range = [0u8; 6];
        out_of_range[..2].copy_from_slice(&1u16.to_le_bytes());
        out_of_range[2..4].copy_from_slice(&1i16.to_le_bytes());
        out_of_range[4..6].copy_from_slice(&SEM_UNDO.to_le_bytes());
        crate::sysvipc::__test_fail_next_sem_undo_reserve();
        if call(
            Syscall::Semop.raw(),
            a2(invalid_member, out_of_range.as_ptr() as u64, 1),
        ) != Some(ENOMEM)
        {
            return Err("SEM_UNDO ENOMEM must precede EFBIG");
        }
        if call(
            Syscall::Semop.raw(),
            a2(invalid_member, out_of_range.as_ptr() as u64, 1),
        ) != Some(EFBIG)
        {
            return Err("out-of-range member must return EFBIG after undo allocation");
        }

        let denied = make_semset(1)?;
        let mut increment = [0u8; 6];
        increment[2..4].copy_from_slice(&1i16.to_le_bytes());
        increment[4..6].copy_from_slice(&SEM_UNDO.to_le_bytes());
        drop_ipc_privilege(FAKE_TASK, 1000);
        crate::sysvipc::__test_fail_next_sem_undo_reserve();
        if call(
            Syscall::Semop.raw(),
            a2(denied, increment.as_ptr() as u64, 1),
        ) != Some(ENOMEM)
        {
            return Err("SEM_UNDO ENOMEM must precede EACCES");
        }
        if call(
            Syscall::Semop.raw(),
            a2(denied, increment.as_ptr() as u64, 1),
        ) != Some(EACCES)
        {
            return Err("denied operation must return EACCES after undo allocation");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_undo_allocation_errno_order
);

fn smoke_abi_ipc_semop_semopm_boundary() -> TestResult {
    with_setup(|| {
        let id = make_semset(1)?;
        let mut sops = alloc::vec![0u8; 500 * 6];
        for i in 0..500 {
            let offset = i * 6;
            let op = if i & 1 == 0 { 1i16 } else { -1i16 };
            sops[offset + 2..offset + 4].copy_from_slice(&op.to_le_bytes());
            sops[offset + 4..offset + 6].copy_from_slice(&SEM_UNDO.to_le_bytes());
        }
        if call(Syscall::Semop.raw(), a2(id, sops.as_ptr() as u64, 500)) != Some(0) {
            return Err("semop must accept the exact Linux SEMOPM boundary");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(0) {
            return Err("500-operation transaction did not preserve its net value");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_semop_semopm_boundary
);

fn smoke_abi_ipc_semop_flag_tolerance_bounds_and_blocking_retry() -> TestResult {
    with_setup(|| {
        let id = make_semset(1)?;
        let mut sop = [0u8; 6];
        sop[2..4].copy_from_slice(&(-1i16).to_le_bytes());
        // Linux ignores sem_flg extension bits rather than rejecting them or
        // interpreting them as IPC_NOWAIT.
        sop[4..6].copy_from_slice(&0x2000i16.to_le_bytes());
        let blocked = call_raw(Syscall::Semop.raw(), a2(id, sop.as_ptr() as u64, 1));
        if blocked.value != 0xDEAD {
            return Err("blocking semop fabricated a completed errno/result");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 1)) != Some(0) {
            return Err("setup: SETVAL did not satisfy the blocked semop");
        }
        // The re-execution must use the kernel-owned sembuf snapshot retained
        // when the operation blocked, not this now-invalid user pointer.
        if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 1)) != Some(0) {
            return Err("blocked semop did not retry its retained operation");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(0) {
            return Err("retried semop did not apply its original decrement");
        }

        let mut out_of_range = [0u8; 6];
        out_of_range[..2].copy_from_slice(&1u16.to_le_bytes());
        out_of_range[2..4].copy_from_slice(&1i16.to_le_bytes());
        if call(
            Syscall::Semop.raw(),
            a2(id, out_of_range.as_ptr() as u64, 1),
        ) != Some(EFBIG)
        {
            return Err("semop sem_num outside the set must return EFBIG");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_semop_flag_tolerance_bounds_and_blocking_retry
);

// A multi-sop semop that fully succeeds applies every delta. Set sem0=0,
// sem1=5; submit {sem0 +2, sem1 -5, sem0 +1}: all satisfiable → sem0=3,
// sem1=0.
fn smoke_abi_ipc_semop_multi_commit() -> TestResult {
    with_setup(|| {
        let id = make_semset(2)?;
        if call(Syscall::Semctl.raw(), a3(id, 1, SETVAL, 5)) != Some(0) {
            return Err("setup: SETVAL sem1=5 failed");
        }
        let mut sops = [0u8; 18];
        // sop0: sem0 += 2
        sops[2..4].copy_from_slice(&2i16.to_le_bytes());
        // sop1: sem1 -= 5
        sops[6..8].copy_from_slice(&1u16.to_le_bytes());
        sops[8..10].copy_from_slice(&(-5i16).to_le_bytes());
        // sop2: sem0 += 1
        sops[12..14].copy_from_slice(&0u16.to_le_bytes());
        sops[14..16].copy_from_slice(&1i16.to_le_bytes());
        if call(Syscall::Semop.raw(), a2(id, sops.as_ptr() as u64, 3)) != Some(0) {
            return Err("satisfiable multi-sop semop should return 0");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(3) {
            return Err("sem0 should be 3 after +2 then +1");
        }
        match call(Syscall::Semctl.raw(), a3(id, 1, GETVAL, 0)) {
            Some(0) => Ok(()),
            _ => Err("sem1 should be 0 after -5"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semop_multi_commit);

// Many private sem sets are created and each is independently addressable —
// exercises the keyed id lookup that replaced the old scratch-clone path.
fn smoke_abi_ipc_semget_many_lookup() -> TestResult {
    with_setup(|| {
        const N: usize = 64;
        let mut ids = [0u64; N];
        for (i, slot) in ids.iter_mut().enumerate() {
            let id = make_semset(1)?;
            // Stamp a distinct value so a mixed-up id shows up on read-back.
            if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, i as u64)) != Some(0) {
                return Err("setup: SETVAL failed");
            }
            *slot = id;
        }
        // Every set must still read back exactly its stamped value.
        for (i, &id) in ids.iter().enumerate() {
            match call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) {
                Some(v) if v == i as i64 => {}
                _ => return Err("a sem set read back a foreign value (id lookup bug)"),
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semget_many_lookup);

// ── Semtimedop ──────────────────────────────────────────────────────
//
// Same atomic operation as semop with a trailing relative timeout.

fn smoke_abi_ipc_semtimedop_pos() -> TestResult {
    with_setup(|| {
        let id = make_semset(1)?;
        let mut sop = [0u8; 6];
        sop[0..2].copy_from_slice(&0u16.to_le_bytes());
        sop[2..4].copy_from_slice(&2i16.to_le_bytes());
        // A null timeout is an indefinite wait, irrelevant on this ready op.
        match call(Syscall::Semtimedop.raw(), a3(id, sop.as_ptr() as u64, 1, 0)) {
            Some(0) => Ok(()),
            _ => Err("semtimedop +2 should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semtimedop_pos);

fn smoke_abi_ipc_semtimedop_neg() -> TestResult {
    with_setup(|| {
        // nsops = 0 → EINVAL (checked before any semid lookup).
        match call(Syscall::Semtimedop.raw(), a3(1, 0x1000, 0, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("semtimedop nsops=0 must be EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semtimedop_neg);

// ── Semctl ──────────────────────────────────────────────────────────
//
// semctl(semid, semnum, cmd, arg). SETVAL then GETVAL round-trips.

fn smoke_abi_ipc_semctl_pos() -> TestResult {
    with_setup(|| {
        let id = make_semset(2)?;
        // SETVAL sem 1 = 5.
        let s = call(Syscall::Semctl.raw(), a3(id, 1, SETVAL, 5));
        if s != Some(0) {
            return Err("semctl SETVAL should return 0");
        }
        // GETVAL sem 1 → 5.
        match call(Syscall::Semctl.raw(), a3(id, 1, GETVAL, 0)) {
            Some(5) => Ok(()),
            _ => Err("semctl GETVAL should read back the SETVAL value"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semctl_pos);

fn smoke_abi_ipc_semctl_pid_and_waiter_state() -> TestResult {
    with_setup(|| {
        let id = make_semset(2)?;
        if call(Syscall::Semctl.raw(), a3(id, 0, GETPID, 0)) != Some(0) {
            return Err("a newly-created semaphore must have sempid 0");
        }

        // SETALL attributes every member to the setter.
        const SETTER: u64 = FAKE_TASK + 10;
        set_task(SETTER);
        let values = [0u16, 1u16];
        if call(
            Syscall::Semctl.raw(),
            a3(id, 0, SETALL, values.as_ptr() as u64),
        ) != Some(0)
        {
            set_task(FAKE_TASK);
            return Err("setup: SETALL failed");
        }
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETPID, 0)) != Some(SETTER as i64)
            || call(Syscall::Semctl.raw(), a3(id, 1, GETPID, 0)) != Some(SETTER as i64)
        {
            return Err("SETALL did not publish the setter as sempid for every member");
        }

        // A complex operation is counted only on its first blocking sembuf:
        // sem0 -1 blocks first, even though the later sem1 zero-wait also
        // cannot proceed. A second task waits directly for sem1 to reach zero.
        const ALTER_WAITER: u64 = FAKE_TASK + 11;
        const ZERO_WAITER: u64 = FAKE_TASK + 12;
        let mut complex = [0u8; 12];
        complex[2..4].copy_from_slice(&(-1i16).to_le_bytes());
        complex[6..8].copy_from_slice(&1u16.to_le_bytes());
        set_task(ALTER_WAITER);
        if call_raw(Syscall::Semop.raw(), a2(id, complex.as_ptr() as u64, 2)).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("setup: decrement waiter did not block");
        }
        let mut wait_zero = [0u8; 6];
        wait_zero[..2].copy_from_slice(&1u16.to_le_bytes());
        set_task(ZERO_WAITER);
        if call_raw(Syscall::Semop.raw(), a2(id, wait_zero.as_ptr() as u64, 1)).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("setup: zero waiter did not block");
        }
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETNCNT, 0)) != Some(1)
            || call(Syscall::Semctl.raw(), a3(id, 0, GETZCNT, 0)) != Some(0)
            || call(Syscall::Semctl.raw(), a3(id, 1, GETNCNT, 0)) != Some(0)
            || call(Syscall::Semctl.raw(), a3(id, 1, GETZCNT, 0)) != Some(1)
        {
            return Err("GETNCNT/GETZCNT did not classify each wait by its first blocker");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, GETPID, 0)) != Some(SETTER as i64)
            || call(Syscall::Semctl.raw(), a3(id, 1, GETPID, 0)) != Some(SETTER as i64)
        {
            return Err("blocked operations changed sempid before successful completion");
        }

        // Interrupting a waiter unlinks it from the observable count.
        crate::handlers::raise_signal_pending(ALTER_WAITER, 10);
        set_task(ALTER_WAITER);
        if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 2)) != Some(EINTR) {
            set_task(FAKE_TASK);
            return Err("interrupted semaphore waiter did not return EINTR");
        }
        crate::handlers::clear_signal_pending(ALTER_WAITER, 10);
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETNCNT, 0)) != Some(0) {
            return Err("interrupted waiter remained in GETNCNT");
        }

        // Satisfy and retry the zero waiter. The successful zero operation
        // updates sempid even though it does not alter semval.
        if call(Syscall::Semctl.raw(), a3(id, 1, SETVAL, 0)) != Some(0) {
            return Err("setup: SETVAL did not satisfy zero waiter");
        }
        set_task(ZERO_WAITER);
        if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 1)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("satisfied zero waiter did not complete");
        }
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 1, GETZCNT, 0)) != Some(0) {
            return Err("completed zero waiter remained in GETZCNT");
        }
        if call(Syscall::Semctl.raw(), a3(id, 1, GETPID, 0)) != Some(ZERO_WAITER as i64) {
            return Err("successful zero-wait operation did not update sempid");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_semctl_pid_and_waiter_state
);

/// Linux evaluates queued operations while holding the semaphore-set lock:
/// insertion order determines scan order, but an older unsatisfied request is
/// skipped rather than imposing head-of-line blocking. Completion is cached
/// before either task runs again, and repeated park registration owns only one
/// wake slot.
fn smoke_abi_ipc_sem_queue_handoff_order_and_waker_dedupe() -> TestResult {
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicU32, Ordering};

    struct CountWake(AtomicU32);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    with_setup(|| {
        let id = make_semset(1)?;
        const OLDER: u64 = FAKE_TASK + 21;
        const YOUNGER: u64 = FAKE_TASK + 22;
        let mut minus_two = [0u8; 6];
        minus_two[2..4].copy_from_slice(&(-2i16).to_le_bytes());
        let mut minus_one = [0u8; 6];
        minus_one[2..4].copy_from_slice(&(-1i16).to_le_bytes());

        set_task(OLDER);
        if call_raw(Syscall::Semop.raw(), a2(id, minus_two.as_ptr() as u64, 1)).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("older -2 operation did not queue");
        }
        set_task(YOUNGER);
        if call_raw(Syscall::Semop.raw(), a2(id, minus_one.as_ptr() as u64, 1)).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("younger -1 operation did not queue");
        }

        let younger_wakes = Arc::new(CountWake(AtomicU32::new(0)));
        let younger_waker = core::task::Waker::from(Arc::clone(&younger_wakes));
        if crate::sysvipc::register_sem_wait_waker(YOUNGER, younger_waker.clone())
            != crate::sysvipc::SemParkState::Pending
            || crate::sysvipc::register_sem_wait_waker(YOUNGER, younger_waker)
                != crate::sysvipc::SemParkState::Pending
        {
            set_task(FAKE_TASK);
            return Err("queued waiter rejected durable waker registration");
        }

        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 1)) != Some(0) {
            return Err("SETVAL failed to drive queued handoff");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(0)
            || call(Syscall::Semctl.raw(), a3(id, 0, GETNCNT, 0)) != Some(1)
        {
            return Err("scan did not skip -2 and commit younger eligible -1");
        }
        if younger_wakes.0.load(Ordering::Relaxed) != 1 {
            return Err("repeated registration produced duplicate wakes");
        }

        // The user's sembuf pointer is deliberately invalid: success must be
        // consumed from the cached terminal result, not re-imported/retried.
        set_task(YOUNGER);
        if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 1)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("completed waiter did not consume cached success");
        }
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 2)) != Some(0) {
            return Err("SETVAL failed to satisfy the remaining waiter");
        }
        set_task(OLDER);
        if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 1)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("older waiter did not receive its later handoff");
        }
        set_task(FAKE_TASK);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_queue_handoff_order_and_waker_dedupe
);

/// Infinite semop waits use their queue-local waker for both semaphore and
/// signal readiness.  A signal wake must borrow that registration rather than
/// consume it: a semaphore completion racing immediately afterward still has
/// to publish and wake the successful terminal result.
fn smoke_abi_ipc_sem_signal_wake_preserves_completion() -> TestResult {
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicU32, Ordering};

    struct CountWake(AtomicU32);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    with_setup(|| {
        let id = make_semset(1)?;
        const WAITER: u64 = FAKE_TASK + 23;
        let mut decrement = [0u8; 6];
        decrement[2..4].copy_from_slice(&(-1i16).to_le_bytes());

        set_task(WAITER);
        if call_raw(Syscall::Semop.raw(), a2(id, decrement.as_ptr() as u64, 1)).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("semaphore signal-wake waiter did not queue");
        }
        let wakes = Arc::new(CountWake(AtomicU32::new(0)));
        if crate::sysvipc::register_sem_wait_waker(
            WAITER,
            core::task::Waker::from(Arc::clone(&wakes)),
        ) != crate::sysvipc::SemParkState::Pending
        {
            set_task(FAKE_TASK);
            return Err("semaphore signal-wake waiter rejected waker registration");
        }

        let ipc_ns = crate::sysvipc::current_ipc_namespace_id();
        crate::sysvipc::wake_sem_waiter_for_signal(WAITER, ipc_ns, id);
        if wakes.0.load(Ordering::Relaxed) != 1 {
            set_task(FAKE_TASK);
            return Err("signal path did not wake the durable semaphore waiter");
        }

        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 1)) != Some(0) {
            return Err("SETVAL failed after semaphore signal wake");
        }
        if wakes.0.load(Ordering::Relaxed) != 2 {
            return Err("signal wake consumed the semaphore completion waker");
        }
        set_task(WAITER);
        if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 1)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("signal/completion race lost the successful semop result");
        }
        set_task(FAKE_TASK);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_signal_wake_preserves_completion
);

/// A single value transition can complete several semaphore operations.  The
/// allocation-free wake queue must preserve the set's handoff order rather
/// than the task-id order used by the global registration index.
fn smoke_abi_ipc_sem_wake_queue_batches_in_handoff_order() -> TestResult {
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicU64, Ordering};

    struct OrderedWake {
        marker: u64,
        order: Arc<AtomicU64>,
    }

    impl OrderedWake {
        fn record(&self) {
            self.order
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                    Some(old * 10 + self.marker)
                })
                .expect("infallible wake-order update");
        }
    }

    impl Wake for OrderedWake {
        fn wake(self: Arc<Self>) {
            self.record();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.record();
        }
    }

    with_setup(|| {
        let id = make_semset(1)?;
        // Deliberately reverse task-id order so a scan of the global sorted
        // waiter index would produce 21 instead of the required FIFO 12.
        const FIRST: u64 = FAKE_TASK + 32;
        const SECOND: u64 = FAKE_TASK + 31;
        let mut decrement = [0u8; 6];
        decrement[2..4].copy_from_slice(&(-1i16).to_le_bytes());

        set_task(FIRST);
        if call_raw(Syscall::Semop.raw(), a2(id, decrement.as_ptr() as u64, 1)).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("first batch waiter did not queue");
        }
        set_task(SECOND);
        if call_raw(Syscall::Semop.raw(), a2(id, decrement.as_ptr() as u64, 1)).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("second batch waiter did not queue");
        }

        let order = Arc::new(AtomicU64::new(0));
        let first_waker = core::task::Waker::from(Arc::new(OrderedWake {
            marker: 1,
            order: Arc::clone(&order),
        }));
        let second_waker = core::task::Waker::from(Arc::new(OrderedWake {
            marker: 2,
            order: Arc::clone(&order),
        }));
        if crate::sysvipc::register_sem_wait_waker(FIRST, first_waker)
            != crate::sysvipc::SemParkState::Pending
            || crate::sysvipc::register_sem_wait_waker(SECOND, second_waker)
                != crate::sysvipc::SemParkState::Pending
        {
            set_task(FAKE_TASK);
            return Err("batch waiters rejected durable waker registration");
        }

        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 2)) != Some(0) {
            return Err("SETVAL failed to complete the waiter batch");
        }
        if order.load(Ordering::Relaxed) != 12 {
            return Err("batched semaphore wakes did not preserve handoff order");
        }

        for task in [FIRST, SECOND] {
            set_task(task);
            if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 1)) != Some(0) {
                set_task(FAKE_TASK);
                return Err("batched waiter did not consume cached success");
            }
        }
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(0) {
            return Err("batched semaphore operations were not committed atomically");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_wake_queue_batches_in_handoff_order
);

/// Linux keeps wait-for-zero operations on separate per-semaphore lists and
/// revisits them when a queued decrement brings the value to zero. An
/// array-wide scan must do the same even when the zero waiter appeared before
/// the decrement that consumes a later increment.
fn smoke_abi_ipc_sem_decrement_restarts_earlier_zero_waiter() -> TestResult {
    with_setup(|| {
        let id = make_semset(1)?;
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 1)) != Some(0) {
            return Err("setup: SETVAL failed for zero-wait restart");
        }

        const ZERO_WAITER: u64 = FAKE_TASK + 40;
        const DECREMENT_WAITER: u64 = FAKE_TASK + 41;
        let wait_zero = [0u8; 6];
        let mut minus_two = [0u8; 6];
        minus_two[2..4].copy_from_slice(&(-2i16).to_le_bytes());

        set_task(ZERO_WAITER);
        if call_raw(Syscall::Semop.raw(), a2(id, wait_zero.as_ptr() as u64, 1)).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("zero operation did not enter the pending queue");
        }
        set_task(DECREMENT_WAITER);
        if call_raw(Syscall::Semop.raw(), a2(id, minus_two.as_ptr() as u64, 1)).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("large decrement did not enter the pending queue");
        }

        let mut increment = [0u8; 6];
        increment[2..4].copy_from_slice(&1i16.to_le_bytes());
        set_task(FAKE_TASK);
        if call(Syscall::Semop.raw(), a2(id, increment.as_ptr() as u64, 1)) != Some(0) {
            return Err("increment failed to release the queued decrement");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(0)
            || call(Syscall::Semctl.raw(), a3(id, 0, GETNCNT, 0)) != Some(0)
            || call(Syscall::Semctl.raw(), a3(id, 0, GETZCNT, 0)) != Some(0)
        {
            return Err("decrement-to-zero did not complete both waiter classes");
        }

        for task in [ZERO_WAITER, DECREMENT_WAITER] {
            set_task(task);
            if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 1)) != Some(0) {
                set_task(FAKE_TASK);
                return Err("zero-restart waiter did not consume cached success");
            }
        }
        set_task(FAKE_TASK);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_decrement_restarts_earlier_zero_waiter
);

/// Linux unlinks an interrupted `sem_queue` directly from its intrusive list.
/// Removing a middle waiter must leave both FIFO neighbours linked and must
/// not change their handoff order.
fn smoke_abi_ipc_sem_middle_cancel_preserves_pending_fifo() -> TestResult {
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicU64, Ordering};

    struct OrderedWake {
        marker: u64,
        order: Arc<AtomicU64>,
    }

    impl OrderedWake {
        fn record(&self) {
            self.order
                .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
                    Some(old * 10 + self.marker)
                })
                .expect("infallible wake-order update");
        }
    }

    impl Wake for OrderedWake {
        fn wake(self: Arc<Self>) {
            self.record();
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.record();
        }
    }

    with_setup(|| {
        let id = make_semset(1)?;
        let mut decrement = [0u8; 6];
        decrement[2..4].copy_from_slice(&(-1i16).to_le_bytes());
        // Deliberately avoid task-id order so the global waiter index cannot
        // accidentally satisfy this FIFO assertion.
        const FIRST: u64 = FAKE_TASK + 35;
        const MIDDLE: u64 = FAKE_TASK + 33;
        const LAST: u64 = FAKE_TASK + 34;
        for task in [FIRST, MIDDLE, LAST] {
            set_task(task);
            if call_raw(Syscall::Semop.raw(), a2(id, decrement.as_ptr() as u64, 1)).value != 0xDEAD
            {
                set_task(FAKE_TASK);
                return Err("semaphore waiter did not enter the pending FIFO");
            }
        }

        let order = Arc::new(AtomicU64::new(0));
        for (task, marker) in [(FIRST, 1), (LAST, 3)] {
            let waker = core::task::Waker::from(Arc::new(OrderedWake {
                marker,
                order: Arc::clone(&order),
            }));
            if crate::sysvipc::register_sem_wait_waker(task, waker)
                != crate::sysvipc::SemParkState::Pending
            {
                set_task(FAKE_TASK);
                return Err("pending FIFO waiter rejected durable waker registration");
            }
        }

        set_task(MIDDLE);
        crate::handlers::raise_signal_pending(MIDDLE, 10);
        if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 1)) != Some(EINTR) {
            crate::handlers::clear_signal_pending(MIDDLE, 10);
            set_task(FAKE_TASK);
            return Err("middle semaphore waiter did not cancel with EINTR");
        }
        crate::handlers::clear_signal_pending(MIDDLE, 10);

        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETNCNT, 0)) != Some(2) {
            return Err("middle cancellation corrupted the pending wait count");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 2)) != Some(0) {
            return Err("SETVAL failed to complete pending FIFO neighbours");
        }
        if order.load(Ordering::Relaxed) != 13 {
            return Err("middle cancellation changed neighbour handoff order");
        }
        for task in [FIRST, LAST] {
            set_task(task);
            if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 1)) != Some(0) {
                set_task(FAKE_TASK);
                return Err("pending FIFO neighbour did not consume cached success");
            }
        }
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(0)
            || call(Syscall::Semctl.raw(), a3(id, 0, GETNCNT, 0)) != Some(0)
        {
            return Err("pending FIFO retained stale state after completion");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_middle_cancel_preserves_pending_fifo
);

fn smoke_abi_ipc_sem_queue_timeout_and_undo_handoff() -> TestResult {
    with_setup(|| {
        let id = make_semset(1)?;
        let mut decrement = [0u8; 6];
        decrement[2..4].copy_from_slice(&(-1i16).to_le_bytes());
        let zero_timeout = [0i64, 0i64];
        const TIMED: u64 = FAKE_TASK + 23;
        set_task(TIMED);
        crate::handlers::raise_signal_pending(TIMED, 10);
        if call(
            Syscall::Semtimedop.raw(),
            a3(
                id,
                decrement.as_ptr() as u64,
                1,
                zero_timeout.as_ptr() as u64,
            ),
        ) != Some(EAGAIN)
        {
            crate::handlers::clear_signal_pending(TIMED, 10);
            set_task(FAKE_TASK);
            return Err("expired semtimedop did not beat a simultaneous signal with EAGAIN");
        }
        crate::handlers::clear_signal_pending(TIMED, 10);
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETNCNT, 0)) != Some(0) {
            return Err("timed-out semaphore waiter remained linked");
        }

        const UNDO_WAITER: u64 = FAKE_TASK + 24;
        decrement[4..6].copy_from_slice(&SEM_UNDO.to_le_bytes());
        set_task(UNDO_WAITER);
        let undo_pid = u64::from(crate::handlers::current_ucred().pid);
        if call_raw(Syscall::Semop.raw(), a2(id, decrement.as_ptr() as u64, 1)).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("SEM_UNDO decrement did not queue");
        }
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 1)) != Some(0)
            || call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(0)
        {
            return Err("SEM_UNDO queued handoff was not committed atomically");
        }
        set_task(UNDO_WAITER);
        if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 1)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("SEM_UNDO waiter did not consume cached success");
        }
        crate::sysvipc::sem_undo_process_exit(undo_pid, UNDO_WAITER);
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(1) {
            return Err("exit did not reverse the queued SEM_UNDO handoff");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_queue_timeout_and_undo_handoff
);

#[cfg(feature = "kernel-test")]
fn smoke_abi_ipc_sem_otime_linux_updates() -> TestResult {
    fn sem_otime(id: u64) -> Result<i64, &'static str> {
        #[cfg(target_arch = "x86_64")]
        const SIZE: usize = 104;
        #[cfg(target_arch = "aarch64")]
        const SIZE: usize = 88;
        const OTIME: usize = 48;

        let mut stat = [0u8; SIZE];
        if call(
            Syscall::Semctl.raw(),
            a3(id, 0, IPC_STAT, stat.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("semctl IPC_STAT failed while reading sem_otime");
        }
        Ok(i64::from_ne_bytes(
            stat[OTIME..OTIME + 8].try_into().unwrap(),
        ))
    }

    with_setup(|| {
        let id = make_semset(1)?;
        if sem_otime(id)? != 0 {
            return Err("new semaphore set must have zero sem_otime");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 0)) != Some(0) || sem_otime(id)? != 0 {
            return Err("SETVAL without a completed waiter must not advance sem_otime");
        }

        // A reset fixture uses a value `now_seconds()` never returns. Zero
        // won't do: early in a run the wall clock can still read 0 s (on
        // aarch64 it is uptime until something sets it).
        const RESET: i64 = -1;

        const OWNER: u64 = FAKE_TASK + 38;
        let mut zero_undo = [0u8; 6];
        zero_undo[4..6].copy_from_slice(&SEM_UNDO.to_le_bytes());
        set_task(OWNER);
        let owner_pid = u64::from(crate::handlers::current_ucred().pid);
        if call(Syscall::Semop.raw(), a2(id, zero_undo.as_ptr() as u64, 1)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("zero SEM_UNDO setup operation failed");
        }
        set_task(FAKE_TASK);
        if !crate::sysvipc::__test_set_sem_otime(id, RESET) {
            return Err("failed to reset sem_otime test fixture");
        }
        crate::sysvipc::sem_undo_process_exit(owner_pid, OWNER);
        if sem_otime(id)? == RESET {
            return Err("process exit with an all-zero SEM_UNDO row must advance sem_otime");
        }

        if !crate::sysvipc::__test_set_sem_otime(id, RESET) {
            return Err("failed to reset sem_otime before waiter test");
        }
        const WAITER: u64 = FAKE_TASK + 39;
        let mut decrement = [0u8; 6];
        decrement[2..4].copy_from_slice(&(-1i16).to_le_bytes());
        set_task(WAITER);
        if call_raw(Syscall::Semop.raw(), a2(id, decrement.as_ptr() as u64, 1)).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("semaphore decrement did not queue for sem_otime test");
        }
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 1)) != Some(0) || sem_otime(id)? == RESET {
            return Err("SETVAL completing a waiter must advance sem_otime");
        }
        set_task(WAITER);
        if call(Syscall::Semop.raw(), a2(id, BAD_PTR, 1)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("sem_otime test waiter did not consume cached success");
        }
        set_task(FAKE_TASK);
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_otime_linux_updates
);

fn smoke_abi_ipc_sem_exit_undo_is_set_atomic() -> TestResult {
    with_setup(|| {
        let id = make_semset(2)?;
        let initial = [1u16, 0u16];
        if call(
            Syscall::Semctl.raw(),
            a3(id, 0, SETALL, initial.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setup: SETALL [1,0] failed");
        }

        const OWNER: u64 = FAKE_TASK + 25;
        let mut establish = [0u8; 12];
        establish[2..4].copy_from_slice(&(-1i16).to_le_bytes());
        establish[4..6].copy_from_slice(&SEM_UNDO.to_le_bytes());
        establish[6..8].copy_from_slice(&1u16.to_le_bytes());
        establish[8..10].copy_from_slice(&1i16.to_le_bytes());
        establish[10..12].copy_from_slice(&SEM_UNDO.to_le_bytes());
        set_task(OWNER);
        let owner_pid = u64::from(crate::handlers::current_ucred().pid);
        if call(Syscall::Semop.raw(), a2(id, establish.as_ptr() as u64, 2)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("setup: two-member SEM_UNDO transaction failed");
        }

        const WAITER: u64 = FAKE_TASK + 26;
        let mut decrement_both = [0u8; 12];
        decrement_both[2..4].copy_from_slice(&(-1i16).to_le_bytes());
        decrement_both[6..8].copy_from_slice(&1u16.to_le_bytes());
        decrement_both[8..10].copy_from_slice(&(-1i16).to_le_bytes());
        set_task(WAITER);
        if call_raw(
            Syscall::Semop.raw(),
            a2(id, decrement_both.as_ptr() as u64, 2),
        )
        .value
            != 0xDEAD
        {
            set_task(FAKE_TASK);
            return Err("setup: atomic decrement waiter did not block");
        }

        crate::sysvipc::sem_undo_process_exit(owner_pid, OWNER);
        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(1)
            || call(Syscall::Semctl.raw(), a3(id, 1, GETVAL, 0)) != Some(0)
        {
            return Err("exit exposed an intermediate SEM_UNDO set state");
        }
        if call(Syscall::Semctl.raw(), a3(id, 1, GETNCNT, 0)) != Some(1) {
            return Err("waiter committed between member-wise undo adjustments");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_exit_undo_is_set_atomic
);

fn smoke_abi_ipc_sem_exit_undo_retains_other_owners() -> TestResult {
    with_setup(|| {
        let id = make_semset(1)?;
        let mut increment = [0u8; 6];
        increment[2..4].copy_from_slice(&1i16.to_le_bytes());
        increment[4..6].copy_from_slice(&SEM_UNDO.to_le_bytes());

        const OWNER_A: u64 = FAKE_TASK + 27;
        set_task(OWNER_A);
        let owner_a_pid = u64::from(crate::handlers::current_ucred().pid);
        if call(Syscall::Semop.raw(), a2(id, increment.as_ptr() as u64, 1)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("setup: first owner's SEM_UNDO increment failed");
        }

        const OWNER_B: u64 = FAKE_TASK + 28;
        set_task(OWNER_B);
        let owner_b_pid = u64::from(crate::handlers::current_ucred().pid);
        if call(Syscall::Semop.raw(), a2(id, increment.as_ptr() as u64, 1)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("setup: second owner's SEM_UNDO increment failed");
        }

        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(2) {
            return Err("setup: both SEM_UNDO increments were not applied");
        }

        crate::sysvipc::sem_undo_process_exit(owner_a_pid, OWNER_A);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(1) {
            return Err("first owner exit did not apply exactly its SEM_UNDO entry");
        }

        crate::sysvipc::sem_undo_process_exit(owner_b_pid, OWNER_B);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(0) {
            return Err("first owner exit discarded the second owner's SEM_UNDO entry");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_exit_undo_retains_other_owners
);

fn smoke_abi_ipc_semctl_observable_errno_order() -> TestResult {
    with_setup(|| {
        // Linux's SETVAL wrapper rejects the value before looking up semid.
        if call(
            Syscall::Semctl.raw(),
            a3(987_654, 999, SETVAL, u32::MAX as u64),
        ) != Some(ERANGE)
        {
            return Err("SETVAL must report ERANGE before semid/semnum lookup");
        }
        let id = make_semset(1)?;
        // semctl_main checks read permission before sem_num for GET*.
        drop_ipc_privilege(FAKE_TASK, 1000);
        if call(Syscall::Semctl.raw(), a3(id, u32::MAX as u64, GETNCNT, 0)) != Some(EACCES) {
            return Err("GETNCNT must report EACCES before invalid sem_num");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_semctl_observable_errno_order
);

fn smoke_abi_ipc_semctl_neg() -> TestResult {
    with_setup(|| {
        // IPC_RMID on a non-existent id → EINVAL.
        match call(Syscall::Semctl.raw(), a3(987654, 0, IPC_RMID, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("semctl IPC_RMID on a bad id must be EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semctl_neg);

fn smoke_abi_ipc_semctl_stat_set_layout() -> TestResult {
    with_setup(|| {
        #[cfg(target_arch = "x86_64")]
        const SIZE: usize = 104;
        #[cfg(target_arch = "x86_64")]
        const NSEMS: usize = 80;
        #[cfg(target_arch = "aarch64")]
        const SIZE: usize = 88;
        #[cfg(target_arch = "aarch64")]
        const NSEMS: usize = 64;

        let id = make_semset(2)?;
        if call(Syscall::Semctl.raw(), a3(987_654, 0, IPC_STAT, BAD_PTR)) != Some(EINVAL) {
            return Err("semctl IPC_STAT must resolve id before copyout");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, IPC_STAT, BAD_PTR)) != Some(EFAULT) {
            return Err("live semctl IPC_STAT bad output must be EFAULT");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, IPC_STAT | IPC_64, BAD_PTR)) != Some(EINVAL) {
            return Err("native semctl must reject IPC_64 tagged commands");
        }
        let mut stat = [0u8; SIZE];
        if call(
            Syscall::Semctl.raw(),
            a3(id, 0, IPC_STAT, stat.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("semctl IPC_STAT failed");
        }
        if u64::from_ne_bytes(stat[NSEMS..NSEMS + 8].try_into().unwrap()) != 2 {
            return Err("semctl IPC_STAT wrote sem_nsems at the wrong ABI offset");
        }

        let mut update = [0u8; SIZE];
        update[20..24].copy_from_slice(&0o640u32.to_ne_bytes());
        if call(Syscall::Semctl.raw(), a3(987_654, 0, IPC_SET, BAD_PTR)) != Some(EFAULT) {
            return Err("semctl IPC_SET must import the full struct before id lookup");
        }
        if call(
            Syscall::Semctl.raw(),
            a3(id, 0, IPC_SET, update.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("semctl IPC_SET failed");
        }
        stat.fill(0);
        let _ = call(
            Syscall::Semctl.raw(),
            a3(id, 0, IPC_STAT, stat.as_mut_ptr() as u64),
        );
        if u32::from_ne_bytes(stat[20..24].try_into().unwrap()) & 0o777 != 0o640 {
            return Err("semctl IPC_SET mode did not round-trip through IPC_STAT");
        }
        let task = crate::handlers::current_task_id();
        drop_ipc_privilege(task, 1000);
        if call(
            Syscall::Semctl.raw(),
            a3(id, 0, IPC_STAT, stat.as_mut_ptr() as u64),
        ) != Some(EACCES)
        {
            return Err("non-readable semctl IPC_STAT must return EACCES");
        }
        if call(
            Syscall::Semctl.raw(),
            a3(id, 0, IPC_SET, update.as_ptr() as u64),
        ) != Some(EPERM)
        {
            return Err("non-owner semctl IPC_SET must return EPERM");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_semctl_stat_set_layout);

/// `ipcperms` bypasses the mode bits for **CAP_IPC_OWNER**, and
/// `ipcctl_obtain_check` bypasses the ownership test for **CAP_SYS_ADMIN** —
/// not for uid 0, which is what every System V IPC check in NARF asked for:
///
///     if (caller_uid == 0) { return true; }
///
/// So a root task that dropped the capability kept the bypass, and a task
/// granted the capability without being root never got one. Both directions
/// are pinned here, and they are different capabilities: holding
/// CAP_IPC_OWNER does not let a non-owner IPC_SET.
fn smoke_abi_ipc_perms_follow_capabilities_not_uid0() -> TestResult {
    with_setup(|| {
        const CAP_IPC_OWNER_BIT: u64 = 1 << 15;
        const CAP_SYS_ADMIN_BIT: u64 = 1 << 21;
        #[cfg(target_arch = "x86_64")]
        const SIZE: usize = 104;
        #[cfg(target_arch = "aarch64")]
        const SIZE: usize = 88;

        let task = crate::handlers::current_task_id();
        // Owner-readable only, created by root.
        let id = match call(Syscall::Semget.raw(), a2(0, 1, IPC_CREAT | 0o600)) {
            Some(id) if id >= 0 => id as u64,
            _ => return Err("setup: semget IPC_PRIVATE|0600 failed"),
        };
        let mut stat = [0u8; SIZE];
        let read = |stat: &mut [u8; SIZE]| {
            call(
                Syscall::Semctl.raw(),
                a3(id, 0, IPC_STAT, stat.as_mut_ptr() as u64),
            )
        };

        // A non-owner uid with no capability: the "other" class is 0.
        drop_ipc_privilege(task, 1000);
        if read(&mut stat) != Some(EACCES) {
            restore_ipc_privilege(task);
            return Err("a non-owner with no capability must get EACCES");
        }
        // The same non-owner uid, granted CAP_IPC_OWNER alone: allowed.
        crate::handlers::__test_set_caps(task, CAP_IPC_OWNER_BIT, CAP_IPC_OWNER_BIT);
        if read(&mut stat) != Some(0) {
            restore_ipc_privilege(task);
            return Err("CAP_IPC_OWNER must bypass the mode bits for a non-owner");
        }
        // But CAP_IPC_OWNER is not the ownership bypass: IPC_SET needs
        // CAP_SYS_ADMIN (`ipcctl_obtain_check`).
        let mut update = [0u8; SIZE];
        update[20..24].copy_from_slice(&0o660u32.to_ne_bytes());
        let set = |update: &[u8; SIZE]| {
            call(
                Syscall::Semctl.raw(),
                a3(id, 0, IPC_SET, update.as_ptr() as u64),
            )
        };
        if set(&update) != Some(EPERM) {
            restore_ipc_privilege(task);
            return Err("CAP_IPC_OWNER must not stand in for the ownership check");
        }
        crate::handlers::__test_set_caps(task, CAP_SYS_ADMIN_BIT, CAP_SYS_ADMIN_BIT);
        if set(&update) != Some(0) {
            restore_ipc_privilege(task);
            return Err("CAP_SYS_ADMIN must bypass the ownership check");
        }
        // And root is not privileged by being root. A set owned by uid 1000
        // with mode 0600 is unreadable by uid 0 once the capabilities are
        // gone: the "other" class is 0 and nothing else applies.
        drop_ipc_privilege(task, 1000);
        let theirs = match call(Syscall::Semget.raw(), a2(0, 1, IPC_CREAT | 0o600)) {
            Some(id) if id >= 0 => id as u64,
            _ => {
                restore_ipc_privilege(task);
                return Err("setup: an unprivileged task must still create its own set");
            }
        };
        crate::handlers::__test_set_caps(task, 0, 0);
        crate::handlers::__test_set_fsids(task, 0, 0);
        let mut other = [0u8; SIZE];
        let read_theirs = call(
            Syscall::Semctl.raw(),
            a3(theirs, 0, IPC_STAT, other.as_mut_ptr() as u64),
        );
        let set_theirs = call(
            Syscall::Semctl.raw(),
            a3(theirs, 0, IPC_SET, update.as_ptr() as u64),
        );
        restore_ipc_privilege(task);
        let _ = call(Syscall::Semctl.raw(), a3(theirs, 0, IPC_RMID, 0));
        if read_theirs != Some(EACCES) || set_theirs != Some(EPERM) {
            return Err("uid 0 without the capabilities must not bypass either check");
        }

        restore_ipc_privilege(task);
        if call(Syscall::Semctl.raw(), a3(id, 0, IPC_RMID, 0)) != Some(0) {
            return Err("cleanup: IPC_RMID failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ipc_perms_follow_capabilities_not_uid0
);

/// `/proc/sysvipc/{sem,msg,shm}` — `ipc_init_proc_interface`'s three tables,
/// one row per live object in the reader's IPC namespace. The whole
/// directory was missing, so `ipcs(1)` and `lsipc(1)`, which read these in
/// preference to walking `*ctl(IPC_STAT)`, saw a machine with no IPC objects
/// on it however many were live.
fn smoke_abi_ipc_proc_sysvipc_tables_list_live_objects() -> TestResult {
    with_setup(|| {
        // An explicit mode: `make_semset` creates with none, and a row that
        // reported 0 either way would not prove the column.
        let sem = match call(Syscall::Semget.raw(), a2(0, 3, IPC_CREAT | 0o600)) {
            Some(id) if id >= 0 => id as u64,
            _ => return Err("setup: semget IPC_PRIVATE|0600 failed"),
        };
        let msg = match call(Syscall::Msgget.raw(), a2(0, IPC_CREAT | 0o600, 0)) {
            Some(id) if id >= 0 => id as u64,
            _ => return Err("setup: msgget IPC_PRIVATE failed"),
        };

        // `kind`: 0 = sem, 1 = msg, 2 = shm, as the procfs hook numbers them.
        let sem_rows = crate::proc_sysvipc_table(0);
        let msg_rows = crate::proc_sysvipc_table(1);
        let cleanup = |()| {
            let _ = call(Syscall::Semctl.raw(), a3(sem, 0, IPC_RMID, 0));
            let _ = call(Syscall::Msgctl.raw(), a2(msg, IPC_RMID, 0));
        };

        // The sem row's columns are key, semid, perms, nsems, then the four
        // ids: `"%10d %10d  %4o %10u %5u %5u %5u %5u %10llu %10llu"`.
        let Some(row) = sem_rows
            .lines()
            .find(|line| line.split_whitespace().nth(1) == Some(&alloc::format!("{sem}")))
        else {
            cleanup(());
            return Err("/proc/sysvipc/sem did not list a live set");
        };
        let cols: alloc::vec::Vec<&str> = row.split_whitespace().collect();
        if cols.len() != 10 {
            cleanup(());
            return Err("/proc/sysvipc/sem row does not have sysvipc_sem_proc_show's columns");
        }
        if cols[2] != "600" || cols[3] != "3" {
            cleanup(());
            return Err("/proc/sysvipc/sem reported the wrong perms or nsems");
        }

        let listed_msg = msg_rows
            .lines()
            .any(|line| line.split_whitespace().nth(1) == Some(&alloc::format!("{msg}")));
        cleanup(());
        if !listed_msg {
            return Err("/proc/sysvipc/msg did not list a live queue");
        }
        // A removed object leaves the table.
        if crate::proc_sysvipc_table(0)
            .lines()
            .any(|line| line.split_whitespace().nth(1) == Some(&alloc::format!("{sem}")))
        {
            return Err("/proc/sysvipc/sem still lists a set after IPC_RMID");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ipc_proc_sysvipc_tables_list_live_objects
);

// ── /proc/sys/kernel/{sem,msg*,shm*} ────────────────────────────────

fn ipc_sysctl_read(path: &[u8]) -> Result<alloc::string::String, &'static str> {
    let fd = call_open(path.as_ptr() as u64, 0).ok_or("open returned a non-Linux status")?;
    if fd < 0 {
        return Err("an IPC limit file could not be opened");
    }
    let mut buf = [0u8; 96];
    let n = call(
        Syscall::Read.raw(),
        a2(fd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
    );
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    match n {
        Some(n) if n >= 0 => {
            Ok(alloc::string::String::from_utf8_lossy(&buf[..n as usize]).into_owned())
        }
        _ => Err("an IPC limit file could not be read"),
    }
}

fn ipc_sysctl_write(path: &[u8], value: &[u8]) -> i64 {
    let fd = match call_open(path.as_ptr() as u64, 1) {
        Some(fd) if fd >= 0 => fd,
        Some(fd) => return fd,
        None => return i64::MIN,
    };
    let n = call(
        Syscall::Write.raw(),
        a2(fd as u64, value.as_ptr() as u64, value.len() as u64),
    )
    .unwrap_or(i64::MIN);
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    n
}

/// `ipc/ipc_sysctl.c`'s eight per-namespace limits exist, round-trip, and
/// refuse what their `ctl_table` entries refuse. None of the files existed:
/// `sysctl -w kernel.msgmni=…` and every `/etc/sysctl.d` drop-in naming one
/// got ENOENT.
fn smoke_abi_ipc_sysctl_limits_round_trip() -> TestResult {
    with_setup(|| {
        crate::sysvipc::__test_reset_limits();
        // `kernel.sem` is the four-value `sem_ctls` vector.
        let sem = ipc_sysctl_read(b"/proc/sys/kernel/sem\0")?;
        if sem.split_ascii_whitespace().count() != 4 {
            crate::sysvipc::__test_reset_limits();
            return Err("kernel.sem must report the four sem_ctls values");
        }
        if ipc_sysctl_write(b"/proc/sys/kernel/sem\0", b"64 1024 32 16\n") <= 0 {
            crate::sysvipc::__test_reset_limits();
            return Err("writing kernel.sem failed");
        }
        let verdict = (|| -> Result<(), &'static str> {
            if ipc_sysctl_read(b"/proc/sys/kernel/sem\0")?
                .split_ascii_whitespace()
                .collect::<alloc::vec::Vec<_>>()
                != ["64", "1024", "32", "16"]
            {
                return Err("kernel.sem did not read back what was written");
            }
            // A partial vector is EINVAL: the handler writes all four or none.
            if ipc_sysctl_write(b"/proc/sys/kernel/sem\0", b"64 1024\n") != -22 {
                return Err("kernel.sem must refuse a short vector with EINVAL");
            }
            for (path, value) in [
                (&b"/proc/sys/kernel/msgmax\0"[..], &b"4096\n"[..]),
                (&b"/proc/sys/kernel/msgmnb\0"[..], &b"8192\n"[..]),
                (&b"/proc/sys/kernel/msgmni\0"[..], &b"64\n"[..]),
                (&b"/proc/sys/kernel/shmmax\0"[..], &b"1048576\n"[..]),
                (&b"/proc/sys/kernel/shmall\0"[..], &b"256\n"[..]),
                (&b"/proc/sys/kernel/shmmni\0"[..], &b"32\n"[..]),
                (&b"/proc/sys/kernel/shm_rmid_forced\0"[..], &b"1\n"[..]),
            ] {
                if ipc_sysctl_write(path, value) <= 0 {
                    return Err("writing an IPC limit failed");
                }
                if ipc_sysctl_read(path)?.trim()
                    != alloc::string::String::from_utf8_lossy(value).trim()
                {
                    return Err("an IPC limit did not read back what was written");
                }
            }
            // The bounded entries: `shm_rmid_forced` is 0..=1, and
            // `msgmni`/`shmmni` are capped by the IDR width (`ipc_mni`).
            if ipc_sysctl_write(b"/proc/sys/kernel/shm_rmid_forced\0", b"2\n") != -22 {
                return Err("shm_rmid_forced must refuse a value above 1");
            }
            if ipc_sysctl_write(b"/proc/sys/kernel/msgmni\0", b"99999999\n") != -22 {
                return Err("msgmni must refuse a value past ipc_mni");
            }
            if ipc_sysctl_write(b"/proc/sys/kernel/msgmax\0", b"not-a-number\n") != -22 {
                return Err("a non-numeric IPC limit write must be EINVAL");
            }
            Ok(())
        })();
        crate::sysvipc::__test_reset_limits();
        verdict
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_sysctl_limits_round_trip);

/// A written limit is what the syscalls then enforce — the whole point of
/// the files. Each of the three object types takes its bound from the
/// namespace's live value.
fn smoke_abi_ipc_sysctl_limits_are_enforced() -> TestResult {
    with_setup(|| {
        crate::sysvipc::__test_reset_limits();
        let verdict = (|| -> Result<(), &'static str> {
            // semget's nsems bound is `sem_ctls[0]`.
            // Only `semmsl` and `semopm` may bind here: the namespace-wide
            // pair stays generous, because earlier cases in this namespace
            // have already created sets and semmns/semmni count those.
            if ipc_sysctl_write(b"/proc/sys/kernel/sem\0", b"4 1024000 8 32000\n") <= 0 {
                return Err("writing kernel.sem failed");
            }
            match call(Syscall::Semget.raw(), a2(0, 5, IPC_CREAT | 0o600)) {
                Some(v) if v == EINVAL => {}
                _ => return Err("semget past the written semmsl must be EINVAL"),
            }
            let id = match call(Syscall::Semget.raw(), a2(0, 4, IPC_CREAT | 0o600)) {
                Some(id) if id >= 0 => id as u64,
                _ => return Err("semget at the written semmsl must succeed"),
            };
            // semop's E2BIG boundary is `sem_ctls[2]`.
            let sops = [0u8; 9 * 6];
            match call(Syscall::Semop.raw(), a2(id, sops.as_ptr() as u64, 9)) {
                Some(v) if v == E2BIG => {}
                _ => {
                    let _ = call(Syscall::Semctl.raw(), a3(id, 0, IPC_RMID, 0));
                    return Err("semop past the written semopm must be E2BIG");
                }
            }
            let _ = call(Syscall::Semctl.raw(), a3(id, 0, IPC_RMID, 0));

            // msgsnd's size bound is `msg_ctlmax`.
            if ipc_sysctl_write(b"/proc/sys/kernel/msgmax\0", b"8\n") <= 0 {
                return Err("writing kernel.msgmax failed");
            }
            let q = match call(Syscall::Msgget.raw(), a2(0, IPC_CREAT | 0o600, 0)) {
                Some(id) if id >= 0 => id as u64,
                _ => return Err("msgget failed"),
            };
            let msg = [0u8; 8 + 16];
            let send = call(Syscall::Msgsnd.raw(), a3(q, msg.as_ptr() as u64, 16, 0));
            let _ = call(Syscall::Msgctl.raw(), a2(q, IPC_RMID, 0));
            match send {
                Some(v) if v == EINVAL => {}
                _ => return Err("msgsnd past the written msgmax must be EINVAL"),
            }

            // shmget's size bound is `shm_ctlmax`.
            if ipc_sysctl_write(b"/proc/sys/kernel/shmmax\0", b"4096\n") <= 0 {
                return Err("writing kernel.shmmax failed");
            }
            match call(Syscall::Shmget.raw(), a3(0, 8192, IPC_CREAT | 0o600, 0)) {
                Some(v) if v == EINVAL => Ok(()),
                Some(v) if v == ENOSYS => Ok(()), // no shmem backing in this build
                _ => Err("shmget past the written shmmax must be EINVAL"),
            }
        })();
        crate::sysvipc::__test_reset_limits();
        verdict
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_sysctl_limits_are_enforced);

/// `shm_rmid_forced` is not a stored flag: writing it runs
/// `shm_destroy_orphaned` over the namespace at once
/// (`proc_ipc_dointvec_minmax_orphans`), and while it is set `shm_close`
/// destroys a segment whose last attachment goes away even though nothing
/// called IPC_RMID — which is the point, since a crashed process cannot then
/// leak a segment that outlives every user of it. One that nobody has
/// attached yet stays for as long as the task that made it lives
/// (`shm_try_destroy_orphaned`), and goes with it (`exit_shm`).
fn smoke_abi_ipc_shm_rmid_forced_destroys_orphans() -> TestResult {
    with_setup(|| {
        crate::sysvipc::__test_reset_limits();
        let mut stat = alloc::vec![0u8; 112];
        let mut there = |id: u64| {
            call(
                Syscall::Shmctl.raw(),
                a3(id, IPC_STAT, stat.as_mut_ptr() as u64, 0),
            ) == Some(0)
        };
        let make = || match call(Syscall::Shmget.raw(), a3(0, 4096, IPC_CREAT | 0o600, 0)) {
            Some(id) if id >= 0 => Some(id as u64),
            _ => None,
        };
        let creator_exits = || {
            let task = crate::handlers::current_task_id();
            crate::handlers::exit_shm(task, task);
        };
        // A build with no shmem backing answers ENOSYS; nothing to test.
        let Some(orphan) = make() else {
            crate::sysvipc::__test_reset_limits();
            return Ok(());
        };
        creator_exits();
        let kept_without_the_limit = there(orphan);
        let fresh = make();
        let forced = ipc_sysctl_write(b"/proc/sys/kernel/shm_rmid_forced\0", b"1\n") > 0;
        let orphan_after = there(orphan);
        let fresh_after = fresh.is_some_and(&mut there);
        creator_exits();
        let fresh_at_exit = fresh.is_some_and(&mut there);
        crate::sysvipc::__test_reset_limits();
        for id in fresh.into_iter().chain([orphan]) {
            let _ = call(Syscall::Shmctl.raw(), a3(id, IPC_RMID, 0, 0));
        }
        if !kept_without_the_limit || fresh.is_none() {
            return Err("a segment must outlive its creator while shm_rmid_forced is 0");
        }
        if !forced {
            return Err("writing shm_rmid_forced failed");
        }
        if orphan_after {
            return Err("shm_rmid_forced did not destroy an already-orphaned segment");
        }
        if !fresh_after {
            return Err("shm_rmid_forced destroyed a segment whose creator lives");
        }
        if fresh_at_exit {
            return Err("a segment that nobody attached outlived its creator");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ipc_shm_rmid_forced_destroys_orphans
);

/// `/proc/sys/fs/mqueue/*` — `ipc/mqueue.c`'s five per-namespace limits,
/// which `mq_open` enforces. None of the files existed and the limits were
/// compile-time constants, so a `/etc/sysctl.d` drop-in naming one got
/// ENOENT and no deployment could change what a queue may be created with.
fn smoke_abi_ipc_mqueue_sysctl_limits() -> TestResult {
    with_setup(|| {
        const MQ_PATHS: [(&[u8], &[u8]); 5] = [
            (b"/proc/sys/fs/mqueue/queues_max\0", b"64\n"),
            (b"/proc/sys/fs/mqueue/msg_max\0", b"20\n"),
            (b"/proc/sys/fs/mqueue/msgsize_max\0", b"4096\n"),
            (b"/proc/sys/fs/mqueue/msg_default\0", b"5\n"),
            (b"/proc/sys/fs/mqueue/msgsize_default\0", b"512\n"),
        ];
        crate::sysvipc::__test_reset_limits();
        let verdict = (|| -> Result<(), &'static str> {
            for (path, value) in MQ_PATHS {
                if ipc_sysctl_write(path, value) <= 0 {
                    return Err("writing an fs/mqueue limit failed");
                }
                if ipc_sysctl_read(path)?.trim()
                    != alloc::string::String::from_utf8_lossy(value).trim()
                {
                    return Err("an fs/mqueue limit did not read back what was written");
                }
            }
            // `proc_dointvec_minmax`'s declared ranges: msg_max is
            // [1, HARD_MSGMAX] and msgsize_max [128, HARD_MSGSIZEMAX].
            if ipc_sysctl_write(b"/proc/sys/fs/mqueue/msg_max\0", b"0\n") != -22 {
                return Err("msg_max must refuse a value below its minimum");
            }
            if ipc_sysctl_write(b"/proc/sys/fs/mqueue/msgsize_max\0", b"64\n") != -22 {
                return Err("msgsize_max must refuse a value below 128");
            }
            if ipc_sysctl_write(b"/proc/sys/fs/mqueue/msg_max\0", b"65537\n") != -22 {
                return Err("msg_max must refuse a value past HARD_MSGMAX");
            }
            Ok(())
        })();
        crate::sysvipc::__test_reset_limits();
        verdict
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mqueue_sysctl_limits);

/// The written limits are what `mq_open` then enforces: an attr past
/// `msg_max`/`msgsize_max` is EINVAL for an unprivileged caller, and a
/// create with no attr takes `msg_default`/`msgsize_default`.
fn smoke_abi_ipc_mqueue_limits_are_enforced() -> TestResult {
    with_setup(|| {
        const O_CREAT: u64 = 0o100;
        const O_RDWR: u64 = 2;
        // The syscall takes the name WITHOUT its leading slash: glibc's
        // `mq_open` validates the `/` itself and passes `name + 1`, which
        // is why the kernel's own tests use a bare name.
        const MQ_NAME: &[u8] = b"narf-mq-limit\0";
        crate::sysvipc::__test_reset_limits();
        let task = crate::handlers::current_task_id();
        let verdict = (|| -> Result<(), &'static str> {
            if ipc_sysctl_write(b"/proc/sys/fs/mqueue/msg_max\0", b"4\n") <= 0
                || ipc_sysctl_write(b"/proc/sys/fs/mqueue/msgsize_max\0", b"256\n") <= 0
                || ipc_sysctl_write(b"/proc/sys/fs/mqueue/msg_default\0", b"3\n") <= 0
                || ipc_sysctl_write(b"/proc/sys/fs/mqueue/msgsize_default\0", b"128\n") <= 0
            {
                return Err("writing the fs/mqueue limits failed");
            }
            // CAP_SYS_RESOURCE is the exemption, so drop it for the bounds to
            // bind at all — exactly as on Linux, where a capable caller is
            // bounded only by HARD_MSGMAX/HARD_MSGSIZEMAX.
            const CAP_SYS_RESOURCE_BIT: u64 = 1 << 24;
            crate::handlers::__test_set_caps(task, !CAP_SYS_RESOURCE_BIT, !CAP_SYS_RESOURCE_BIT);
            // attr = { maxmsg: 8, msgsize: 128 } — past the written msg_max.
            let attr: [i64; 4] = [0, 8, 128, 0];
            let over = call(
                Syscall::MqOpen.raw(),
                a3(
                    MQ_NAME.as_ptr() as u64,
                    O_CREAT | O_RDWR,
                    0o600,
                    attr.as_ptr() as u64,
                ),
            );
            if over != Some(EINVAL) {
                if let Some(fd) = over.filter(|v| *v >= 0) {
                    let _ = call(Syscall::Close.raw(), a0(fd as u64));
                    let _ = call(Syscall::MqUnlink.raw(), a0(MQ_NAME.as_ptr() as u64));
                }
                return Err("mq_open past the written msg_max must be EINVAL");
            }
            // No attr: the defaults apply and the create succeeds.
            let opened = call(
                Syscall::MqOpen.raw(),
                a3(MQ_NAME.as_ptr() as u64, O_CREAT | O_RDWR, 0o600, 0),
            );
            let fd = match opened {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("mq_open with no attr must take the defaults and succeed"),
            };
            let mut got = [0i64; 4];
            let attrs = call(
                Syscall::MqGetsetattr.raw(),
                a3(fd, 0, got.as_mut_ptr() as u64, 0),
            );
            let _ = call(Syscall::Close.raw(), a0(fd));
            let _ = call(Syscall::MqUnlink.raw(), a0(MQ_NAME.as_ptr() as u64));
            if attrs != Some(0) {
                return Err("mq_getsetattr on the new queue failed");
            }
            if got[1] != 3 || got[2] != 128 {
                return Err("a default-attr queue did not take msg_default/msgsize_default");
            }
            Ok(())
        })();
        crate::sysvipc::__test_reset_limits();
        restore_ipc_privilege(task);
        let _ = call(
            Syscall::MqUnlink.raw(),
            a0(c"narf-mq-limit".as_ptr() as u64),
        );
        verdict
    })
}
kernel_test_in!(
    "syscall_abi/mqlimits",
    smoke_abi_ipc_mqueue_limits_are_enforced
);

/// `do_mq_timedsend` validates the priority and the length BEFORE it reads
/// the message, so an oversized or bad-priority send through an unreadable
/// pointer is EMSGSIZE/EINVAL, not EFAULT — and `do_mq_notify` refuses
/// signal 0, which is not a signal.
fn smoke_abi_ipc_mqueue_send_errno_order() -> TestResult {
    with_setup(|| {
        const O_CREAT: u64 = 0o100;
        const O_RDWR: u64 = 2;
        const MQ_PRIO_MAX: u64 = 32_768;
        let name = c"narf-mq-order";
        let attr: [i64; 4] = [0, 4, 64, 0];
        let fd = match call(
            Syscall::MqOpen.raw(),
            a3(
                name.as_ptr() as u64,
                O_CREAT | O_RDWR,
                0o600,
                attr.as_ptr() as u64,
            ),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("setup: mq_open failed"),
        };
        // msg_len past mq_msgsize, through a pointer that would fault.
        let oversized = call(Syscall::MqTimedsend.raw(), a4(fd, BAD_PTR, 128, 0, 0));
        // A priority at MQ_PRIO_MAX, same unreadable pointer.
        let bad_prio = call(
            Syscall::MqTimedsend.raw(),
            a4(fd, BAD_PTR, 4, MQ_PRIO_MAX, 0),
        );
        // SIGEV_SIGNAL (notify 0) with signo 0.
        let sigev = [0u64; 8];
        let notify = call(Syscall::MqNotify.raw(), a1(fd, sigev.as_ptr() as u64));
        let _ = call(Syscall::Close.raw(), a0(fd));
        let _ = call(Syscall::MqUnlink.raw(), a0(name.as_ptr() as u64));
        if oversized != Some(EMSGSIZE) {
            return Err("mq_timedsend past mq_msgsize must be EMSGSIZE before the copy");
        }
        if bad_prio != Some(EINVAL) {
            return Err("mq_timedsend at MQ_PRIO_MAX must be EINVAL before the copy");
        }
        if notify != Some(EINVAL) {
            return Err("mq_notify with signal 0 must be EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_mqueue_send_errno_order);

fn smoke_abi_ipc_semctl_info_and_indexed_stat() -> TestResult {
    with_setup(|| {
        #[cfg(target_arch = "x86_64")]
        const STAT_SIZE: usize = 104;
        #[cfg(target_arch = "aarch64")]
        const STAT_SIZE: usize = 88;

        let read_i32 = |bytes: &[u8], offset: usize| {
            i32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap())
        };
        let mut info = [0u8; 40];
        let _ = call_raw(
            Syscall::Semctl.raw(),
            a3(0, 0, SEM_INFO, info.as_mut_ptr() as u64),
        );
        let usage_before = (read_i32(&info, 28), read_i32(&info, 36));
        let id = make_semset(2)?;
        info.fill(0);
        let _ = call_raw(
            Syscall::Semctl.raw(),
            a3(id, 0, SEM_INFO, info.as_mut_ptr() as u64),
        );
        if (read_i32(&info, 28), read_i32(&info, 36)) != (usage_before.0 + 1, usage_before.1 + 2) {
            return Err("semget did not update exact namespace usage");
        }
        info.fill(0);
        let ipc_info = call_raw(
            Syscall::Semctl.raw(),
            a3(id, 0, IPC_INFO, info.as_mut_ptr() as u64),
        );
        let index = id & IPCMNI_IDX_MASK;
        if ipc_info.value < index
            || read_i32(&info, 0) != 1_024_000_000
            || read_i32(&info, 4) != 32_000
            || read_i32(&info, 8) != 1_024_000_000
            || read_i32(&info, 12) != 1_024_000_000
            || read_i32(&info, 16) != 32_000
            || read_i32(&info, 20) != 500
            || read_i32(&info, 24) != 500
            || read_i32(&info, 28) != 20
            || read_i32(&info, 32) != 32_767
            || read_i32(&info, 36) != 32_767
        {
            return Err("semctl IPC_INFO did not expose Linux semaphore limits");
        }

        info.fill(0);
        let sem_info = call_raw(
            Syscall::Semctl.raw(),
            a3(id, 0, SEM_INFO, info.as_mut_ptr() as u64),
        );
        if sem_info.value < index || read_i32(&info, 28) < 1 || read_i32(&info, 36) < 2 {
            return Err("semctl SEM_INFO did not aggregate live sets and semaphores");
        }

        let mut stat = [0u8; STAT_SIZE];
        if call(
            Syscall::Semctl.raw(),
            a3(index, 0, SEM_STAT, stat.as_mut_ptr() as u64),
        ) != Some(id as i64)
        {
            return Err("semctl SEM_STAT did not return the indexed set's full id");
        }
        if call(Syscall::Semctl.raw(), a3(987_654, 0, SEM_STAT, BAD_PTR)) != Some(EINVAL) {
            return Err("semctl SEM_STAT must resolve its index before copyout");
        }
        if call(Syscall::Semctl.raw(), a3(index, 0, SEM_STAT, BAD_PTR)) != Some(EFAULT) {
            return Err("semctl SEM_STAT bad output must return EFAULT after lookup");
        }
        if call(
            Syscall::Semctl.raw(),
            a3(u64::from(u32::MAX), 0, IPC_INFO, BAD_PTR),
        ) != Some(EINVAL)
        {
            return Err("negative semctl id must precede IPC_INFO copyout");
        }

        let task = crate::handlers::current_task_id();
        drop_ipc_privilege(task, 1000);
        if call(
            Syscall::Semctl.raw(),
            a3(index, 0, SEM_STAT, stat.as_mut_ptr() as u64),
        ) != Some(EACCES)
        {
            return Err("SEM_STAT must enforce read permission");
        }
        if call(
            Syscall::Semctl.raw(),
            a3(index, 0, SEM_STAT_ANY, stat.as_mut_ptr() as u64),
        ) != Some(id as i64)
        {
            return Err("SEM_STAT_ANY must bypass ordinary read permission");
        }
        restore_ipc_privilege(task);
        if call(Syscall::Semctl.raw(), a3(id, 0, IPC_RMID, 0)) != Some(0) {
            return Err("semctl info test cleanup failed");
        }
        info.fill(0);
        let _ = call_raw(
            Syscall::Semctl.raw(),
            a3(id, 0, SEM_INFO, info.as_mut_ptr() as u64),
        );
        if (read_i32(&info, 28), read_i32(&info, 36)) != usage_before {
            return Err("semctl IPC_RMID did not restore exact namespace usage");
        }
        let replacement = make_semset(1)?;
        if replacement & IPCMNI_IDX_MASK != index || replacement == id {
            return Err("semget did not reuse the freed slot with a new sequence id");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, IPC_STAT, BAD_PTR)) != Some(EINVAL) {
            return Err("stale semaphore sequence id must return EINVAL before copyout");
        }
        if call(
            Syscall::Semctl.raw(),
            a3(index, 0, SEM_STAT, stat.as_mut_ptr() as u64),
        ) != Some(replacement as i64)
        {
            return Err("SEM_STAT slot lookup did not return the replacement full id");
        }
        if call(Syscall::Semctl.raw(), a3(replacement, 0, IPC_RMID, 0)) != Some(0) {
            return Err("replacement semaphore cleanup failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_semctl_info_and_indexed_stat
);

#[cfg(feature = "kernel-test")]
fn smoke_abi_ipc_semget_limits_and_undo_rollback() -> TestResult {
    struct ResetLimit;
    impl Drop for ResetLimit {
        fn drop(&mut self) {
            crate::sysvipc::__test_set_semmni(0);
        }
    }

    with_setup(|| {
        if call(Syscall::Semget.raw(), a2(0x55aa, 32_001, 0)) != Some(EINVAL) {
            return Err("semget above Linux SEMMSL must return EINVAL before lookup");
        }
        let baseline = crate::sysvipc::__test_sem_set_count();
        crate::sysvipc::__test_set_semmni(baseline.saturating_add(1));
        let _reset = ResetLimit;
        let id = make_semset(1)?;
        if call(Syscall::Semget.raw(), a2(0, 1, IPC_CREAT)) != Some(ENOSPC) {
            return Err("semget at SEMMNI must return ENOSPC");
        }
        crate::sysvipc::__test_set_semmni(0);

        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 1)) != Some(0) {
            return Err("setup: SETVAL before SEM_UNDO rollback failed");
        }
        let mut sops = [0u8; 12];
        sops[2..4].copy_from_slice(&1i16.to_le_bytes());
        sops[4..6].copy_from_slice(&SEM_UNDO.to_le_bytes());
        sops[8..10].copy_from_slice(&(-3i16).to_le_bytes());
        sops[10..12].copy_from_slice(&(SEM_UNDO | IPC_NOWAIT as i16).to_le_bytes());
        if call(Syscall::Semop.raw(), a2(id, sops.as_ptr() as u64, 2)) != Some(EAGAIN) {
            return Err("unsatisfied SEM_UNDO transaction must fail atomically");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(1) {
            return Err("failed SEM_UNDO transaction changed the semaphore value");
        }
        let pid = u64::from(crate::handlers::current_ucred().pid);
        crate::sysvipc::sem_undo_process_exit(pid, crate::handlers::current_task_id());
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(1) {
            return Err("failed SEM_UNDO transaction leaked an exit adjustment");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, IPC_RMID, 0)) != Some(0) {
            return Err("semget limit test cleanup failed");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_semget_limits_and_undo_rollback
);

fn smoke_abi_ipc_sem_undo_and_rmid_wake() -> TestResult {
    with_setup(|| {
        let id = make_semset(1)?;
        let mut sop = [0u8; 6];
        sop[2..4].copy_from_slice(&1i16.to_le_bytes());
        sop[4..6].copy_from_slice(&SEM_UNDO.to_le_bytes());
        if call(Syscall::Semop.raw(), a2(id, sop.as_ptr() as u64, 1)) != Some(0) {
            return Err("SEM_UNDO setup operation failed");
        }
        let pid = u64::from(crate::handlers::current_ucred().pid);
        crate::sysvipc::sem_undo_process_exit(pid, crate::handlers::current_task_id());
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(0) {
            return Err("process exit did not reverse SEM_UNDO adjustment");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, GETPID, 0)) != Some(pid as i64) {
            return Err("exit-time SEM_UNDO did not publish the exiting process as sempid");
        }

        crate::sysvipc::__test_begin_removed_wait(0, id);
        if call(Syscall::Semctl.raw(), a3(id, 0, IPC_RMID, 0)) != Some(0) {
            return Err("semctl IPC_RMID setup failed");
        }
        if call(Syscall::Semop.raw(), a2(id, sop.as_ptr() as u64, 1)) != Some(EIDRM) {
            return Err("a semaphore waiter awakened by RMID must receive EIDRM");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_undo_and_rmid_wake
);

fn smoke_abi_ipc_sem_rmid_only_retires_target_set_waiters() -> TestResult {
    with_setup(|| {
        let removed_id = make_semset(1)?;
        let live_id = make_semset(1)?;
        let mut decrement = [0u8; 6];
        decrement[2..4].copy_from_slice(&(-1i16).to_le_bytes());

        const REMOVED_WAITER: u64 = FAKE_TASK + 36;
        set_task(REMOVED_WAITER);
        if call_raw(
            Syscall::Semop.raw(),
            a2(removed_id, decrement.as_ptr() as u64, 1),
        )
        .value
            != 0xDEAD
        {
            set_task(FAKE_TASK);
            return Err("removed-set waiter did not block");
        }

        const LIVE_WAITER: u64 = FAKE_TASK + 37;
        set_task(LIVE_WAITER);
        if call_raw(
            Syscall::Semop.raw(),
            a2(live_id, decrement.as_ptr() as u64, 1),
        )
        .value
            != 0xDEAD
        {
            set_task(FAKE_TASK);
            return Err("live-set waiter did not block");
        }

        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(removed_id, 0, IPC_RMID, 0)) != Some(0) {
            return Err("IPC_RMID failed for target semaphore set");
        }
        set_task(REMOVED_WAITER);
        if call(Syscall::Semop.raw(), a2(removed_id, BAD_PTR, 1)) != Some(EIDRM) {
            set_task(FAKE_TASK);
            return Err("target-set waiter did not consume EIDRM");
        }

        set_task(FAKE_TASK);
        if call(Syscall::Semctl.raw(), a3(live_id, 0, GETNCNT, 0)) != Some(1) {
            return Err("IPC_RMID disturbed another set's pending waiter");
        }
        if call(Syscall::Semctl.raw(), a3(live_id, 0, SETVAL, 1)) != Some(0) {
            return Err("SETVAL failed on unaffected semaphore set");
        }
        set_task(LIVE_WAITER);
        if call(Syscall::Semop.raw(), a2(live_id, BAD_PTR, 1)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("unaffected set waiter did not consume cached success");
        }
        set_task(FAKE_TASK);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_rmid_only_retires_target_set_waiters
);

fn smoke_abi_ipc_retained_semop_and_shared_undo() -> TestResult {
    with_setup(|| {
        let id = make_semset(1)?;
        let mut original = [0u8; 6];
        original[2..4].copy_from_slice(&1i16.to_le_bytes());
        crate::sysvipc::__test_stage_sem_wait(id, &original);
        original[2..4].copy_from_slice(&2i16.to_le_bytes());
        if call(Syscall::Semop.raw(), a2(id, original.as_ptr() as u64, 1)) != Some(0) {
            return Err("staged semop re-execution failed");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(1) {
            return Err("semop re-imported a user-mutated sembuf after park");
        }

        let mut undo = [0u8; 6];
        undo[2..4].copy_from_slice(&1i16.to_le_bytes());
        undo[4..6].copy_from_slice(&SEM_UNDO.to_le_bytes());
        if call(Syscall::Semop.raw(), a2(id, undo.as_ptr() as u64, 1)) != Some(0) {
            return Err("shared SEM_UNDO setup failed");
        }
        let parent = u64::from(crate::handlers::current_ucred().pid);
        let child = parent.wrapping_add(0x4000_0000);
        crate::sysvipc::clone_sem_undo(parent, child, true);
        crate::sysvipc::sem_undo_process_exit(parent, 0);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(2) {
            return Err("CLONE_SYSVSEM applied undo before the final sharer exited");
        }
        crate::sysvipc::sem_undo_process_exit(child, 0);
        if call(Syscall::Semctl.raw(), a3(id, 0, GETVAL, 0)) != Some(1) {
            return Err("final CLONE_SYSVSEM sharer did not apply the shared undo list");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_retained_semop_and_shared_undo);

/// A parked call that a signal finds at its system call instruction again.
struct ParkedCall {
    args: SyscallArgs,
    ret: Option<SyscallReturn>,
    rip: u64,
    /// Whether the handler's frame was built for a call to complete as -EINTR.
    interrupted: Option<bool>,
}

impl ParkedCall {
    const RIP: u64 = 0x40_1000;

    /// Run a handler for SIGUSR1 in `FAKE_TASK`, which is parked in `syscall`.
    fn take_signal(syscall: Syscall) -> Result<Self, &'static str> {
        const SIGUSR1: u32 = 10;
        if call(Syscall::Sigaction.raw(), a1(u64::from(SIGUSR1), 0x400000)) != Some(0) {
            return Err("setup: cannot install a handler");
        }
        crate::handlers::set_signal_mask_for_task(FAKE_TASK, 0);
        crate::handlers::raise_signal_pending(FAKE_TASK, SIGUSR1);
        let mut ctx = Self {
            args: SyscallArgs::default(),
            ret: None,
            rip: Self::RIP,
            interrupted: None,
        };
        if !crate::handlers::default_signal_delivery_restart_pending(&mut ctx, syscall.raw()) {
            return Err("setup: the signal was not delivered");
        }
        Ok(ctx)
    }

    /// The call returns -EINTR after the handler.
    fn is_interrupted(&self) -> bool {
        self.interrupted == Some(true) && self.ret.is_none() && self.rip == Self::RIP
    }
}

impl TrapContext for ParkedCall {
    fn args(&self) -> &SyscallArgs {
        &self.args
    }
    fn set_return(&mut self, ret: SyscallReturn) {
        self.ret = Some(ret);
    }
    fn user_rsp(&self) -> u64 {
        0
    }
    fn rip(&self) -> u64 {
        self.rip
    }
    fn set_rip(&mut self, rip: u64) {
        self.rip = rip;
    }
    fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
        false
    }
    fn returning_to_user(&self) -> bool {
        true
    }
    fn deliver_signal(&mut self, params: &crate::SigDeliveryParams) -> bool {
        self.interrupted = Some(params.prerewound_syscall);
        true
    }
}

/// One `struct sembuf` that takes 1 from semaphore 0.
fn decrement_one(flags: i16) -> [u8; 6] {
    let mut sop = [0u8; 6];
    sop[2..4].copy_from_slice(&(-1i16).to_le_bytes());
    sop[4..6].copy_from_slice(&flags.to_le_bytes());
    sop
}

/// Two sets whose waits the kernel keeps in the same shard, ids first, and
/// every set made on the way there.
fn semsets_in_one_shard() -> Result<(u64, u64, alloc::vec::Vec<u64>), &'static str> {
    let mut made = alloc::vec::Vec::new();
    loop {
        let id = make_semset(1)?;
        let twin = made
            .iter()
            .copied()
            .find(|old: &u64| (old ^ id) & 0xff == 0);
        made.push(id);
        if let Some(twin) = twin {
            return Ok((twin, id, made));
        }
        if made.len() > 256 {
            return Err("setup: 257 semaphore sets share no shard");
        }
    }
}

/// Block on `first` and leave the call by `leave`, then block on `second`:
/// the thread is counted as a waiter of the second set alone, and each set can
/// be removed.
fn check_left_sem_wait(leave: fn() -> Result<(), &'static str>) -> Result<(), &'static str> {
    let (first, second, made) = semsets_in_one_shard()?;
    let take = decrement_one(0);
    let block = |id: u64| {
        let blocked = call_raw(Syscall::Semop.raw(), a2(id, take.as_ptr() as u64, 1));
        blocked.value == 0xDEAD
    };
    let waiters = |id: u64| call(Syscall::Semctl.raw(), a3(id, 0, GETNCNT, 0));

    if !block(first) || waiters(first) != Some(1) {
        return Err("semop on an empty semaphore should block");
    }
    leave()?;
    if !block(second) {
        return Err("semop on another set should block");
    }
    if waiters(first) != Some(0) || waiters(second) != Some(1) {
        return Err("a thread must wait on the set of its latest semop alone");
    }
    for id in made {
        if call(Syscall::Semctl.raw(), a3(id, 0, IPC_RMID, 0)) != Some(0) {
            return Err("IPC_RMID failed");
        }
    }
    if call(Syscall::Semop.raw(), a2(second, BAD_PTR, 1)) != Some(EIDRM) {
        return Err("the waiter of a removed set must get -EIDRM");
    }
    Ok(())
}

/// `semop(2)` that a handler interrupts is over: -EINTR, whatever SA_RESTART
/// says, and the thread no longer waits on the set.
fn smoke_abi_ipc_sem_wait_ends_at_a_handler() -> TestResult {
    with_setup(|| {
        check_left_sem_wait(|| {
            if ParkedCall::take_signal(Syscall::Semop)?.is_interrupted() {
                Ok(())
            } else {
                Err("a handler must end a blocked semop with -EINTR")
            }
        })
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_wait_ends_at_a_handler
);

/// A blocked semop that is never run again, as when a tracer moves the thread,
/// does not outlive the thread's next one.
fn smoke_abi_ipc_sem_wait_gives_way_to_the_next() -> TestResult {
    with_setup(|| check_left_sem_wait(|| Ok(())))
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_wait_gives_way_to_the_next
);

/// `do_semtimedop` reads the status of its queue entry before it tests for a
/// signal: an operation done before the handler runs is reported as done.
fn smoke_abi_ipc_sem_completion_beats_a_handler() -> TestResult {
    with_setup(|| {
        let id = make_semset(1)?;
        let take = decrement_one(0);
        if call_raw(Syscall::Semop.raw(), a2(id, take.as_ptr() as u64, 1)).value != 0xDEAD {
            return Err("semop on an empty semaphore should block");
        }
        if call(Syscall::Semctl.raw(), a3(id, 0, SETVAL, 1)) != Some(0) {
            return Err("SETVAL failed");
        }
        let ctx = ParkedCall::take_signal(Syscall::Semop)?;
        if ctx.interrupted != Some(false)
            || ctx.ret != Some(SyscallReturn::ok(0))
            || ctx.rip <= ParkedCall::RIP
        {
            return Err("a semop that took the semaphore must return 0, not -EINTR");
        }
        let again = decrement_one(IPC_NOWAIT as i16);
        if call(Syscall::Semop.raw(), a2(id, again.as_ptr() as u64, 1)) != Some(EAGAIN) {
            return Err("the result of the interrupted semop was used twice");
        }
        let _ = call(Syscall::Semctl.raw(), a3(id, 0, IPC_RMID, 0));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_sem_completion_beats_a_handler
);

/// The message of a blocked `msgsnd(2)` that a handler interrupted is not
/// sent, and the next msgsnd sends its own.
fn smoke_abi_ipc_msgsnd_after_a_handler_sends_its_message() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        crate::sysvipc::__test_stage_msg_send(id, 1, b"old", 0);
        if !ParkedCall::take_signal(Syscall::Msgsnd)?.is_interrupted() {
            return Err("a handler must end a blocked msgsnd with -EINTR");
        }
        let mut message = [0u8; 11];
        message[..8].copy_from_slice(&2i64.to_ne_bytes());
        message[8..].copy_from_slice(b"new");
        if call(Syscall::Msgsnd.raw(), a3(id, message.as_ptr() as u64, 3, 0)) != Some(0) {
            return Err("msgsnd failed after an interrupted one");
        }
        let mut received = [0u8; 11];
        let args = SyscallArgs {
            arg0: id,
            arg1: received.as_mut_ptr() as u64,
            arg2: 3,
            arg3: 0,
            arg4: IPC_NOWAIT,
            arg5: 0,
        };
        if call(Syscall::Msgrcv.raw(), args) != Some(3) || received != message {
            return Err("msgsnd sent the message of the call that was interrupted");
        }
        let _ = call(Syscall::Msgctl.raw(), a2(id, IPC_RMID, 0));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_msgsnd_after_a_handler_sends_its_message
);

fn smoke_abi_ipc_wait_restart_classification() -> TestResult {
    with_setup(|| {
        for syscall in [
            Syscall::Semop,
            Syscall::Semtimedop,
            Syscall::Msgsnd,
            Syscall::Msgrcv,
        ] {
            if crate::handlers::__test_is_restartable_syscall(syscall.raw()) {
                return Err("blocking SysV IPC syscall must not be SA_RESTART-restarted");
            }
        }
        if !crate::handlers::__test_is_restartable_syscall(Syscall::Read.raw()) {
            return Err("restart classification test control unexpectedly failed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_wait_restart_classification);

// ════════════════════════════════════════════════════════════════════
// System V message queues
// ════════════════════════════════════════════════════════════════════

/// msgget a private queue; return the id.
fn make_msgq() -> Result<u64, &'static str> {
    match call(Syscall::Msgget.raw(), a1(0, IPC_CREAT)) {
        Some(id) if id >= 0 => Ok(id as u64),
        _ => Err("setup: msgget IPC_PRIVATE failed"),
    }
}

// ── Msgget ──────────────────────────────────────────────────────────

fn smoke_abi_ipc_msgget_pos() -> TestResult {
    with_setup(|| {
        // msgget(key=IPC_PRIVATE, msgflg=IPC_CREAT) → a non-negative SysV id.
        match call(Syscall::Msgget.raw(), a1(0, IPC_CREAT)) {
            Some(id) if id >= 0 => Ok(()),
            _ => Err("msgget IPC_PRIVATE should return a non-negative id"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgget_pos);

fn smoke_abi_ipc_msgget_neg() -> TestResult {
    with_setup(|| {
        // A non-private key with no IPC_CREAT that doesn't exist → ENOENT.
        match call(Syscall::Msgget.raw(), a1(0x5151, 0)) {
            Some(v) if v == ENOENT => Ok(()),
            _ => Err("msgget of a missing key without IPC_CREAT must be ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgget_neg);

// ── Msgsnd ──────────────────────────────────────────────────────────
//
// msgsnd(msqid, msgp, msgsz, msgflg). msgp = { i64 mtype; u8 mtext[]; }.

fn smoke_abi_ipc_msgsnd_pos() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        // mtype = 1, payload = "ping".
        let mut buf = [0u8; 8 + 4];
        buf[0..8].copy_from_slice(&1i64.to_le_bytes());
        buf[8..12].copy_from_slice(b"ping");
        match call(Syscall::Msgsnd.raw(), a3(id, buf.as_ptr() as u64, 4, 0)) {
            Some(0) => Ok(()),
            _ => Err("msgsnd of a valid message should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgsnd_pos);

fn smoke_abi_ipc_msgsnd_neg() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        // mtype <= 0 is invalid → EINVAL.
        let mut buf = [0u8; 8 + 2];
        buf[0..8].copy_from_slice(&0i64.to_le_bytes());
        match call(Syscall::Msgsnd.raw(), a3(id, buf.as_ptr() as u64, 2, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("msgsnd with mtype<=0 must be EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgsnd_neg);

fn smoke_abi_ipc_msgsnd_fault_order() -> TestResult {
    with_setup(|| {
        // Linux's ksys_msgsnd imports mtype before do_msgsnd validates msgsz
        // or resolves msqid.
        match call(
            Syscall::Msgsnd.raw(),
            a3(u64::MAX, BAD_PTR, 8193, IPC_NOWAIT),
        ) {
            Some(EFAULT) => Ok(()),
            _ => Err("msgsnd bad msgp must be EFAULT before size/id validation"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgsnd_fault_order);

fn smoke_abi_ipc_msgsnd_retains_kernel_snapshot() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        let mut user_msg = [0u8; 11];
        user_msg[..8].copy_from_slice(&9i64.to_ne_bytes());
        user_msg[8..].copy_from_slice(b"new");
        crate::sysvipc::__test_stage_msg_send(id, 7, b"old", 0);
        if !crate::sysvipc::__test_reblock_staged_msg_send(id)
            || !crate::sysvipc::__test_reblock_staged_msg_send(id)
        {
            return Err("staged msgsnd lost its owned payload across repeated rechecks");
        }
        if call(
            Syscall::Msgsnd.raw(),
            a3(id, user_msg.as_ptr() as u64, 3, 0),
        ) != Some(0)
        {
            return Err("staged msgsnd re-execution failed");
        }
        let mut received = [0u8; 11];
        let result = call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: id,
                arg1: received.as_mut_ptr() as u64,
                arg2: 3,
                arg3: 0,
                arg4: IPC_NOWAIT,
                ..Default::default()
            },
        );
        if result.status != SyscallReturn::OK || result.value != 3 {
            return Err("receiving retained msgsnd snapshot failed");
        }
        if i64::from_ne_bytes(received[..8].try_into().unwrap()) != 7 || &received[8..] != b"old" {
            return Err("msgsnd re-imported user-mutated type or payload after park");
        }

        let removed = make_msgq()?;
        crate::sysvipc::__test_stage_msg_send(removed, 7, b"removed", 0);
        crate::handlers::raise_signal_pending(crate::handlers::current_task_id(), 10);
        if call(Syscall::Msgctl.raw(), a2(removed, IPC_RMID, 0)) != Some(0) {
            return Err("setup: staged sender queue removal failed");
        }
        if call(
            Syscall::Msgsnd.raw(),
            a3(removed, BAD_PTR, u64::MAX, IPC_NOWAIT),
        ) != Some(EIDRM)
        {
            return Err("RMID must beat a simultaneous signal for a staged sender");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgsnd_retains_kernel_snapshot);

// ── Msgrcv ──────────────────────────────────────────────────────────
//
// msgrcv(msqid, msgp, msgsz, msgtyp, msgflg). Returns the payload length.

fn smoke_abi_ipc_msgrcv_pos() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        let mut sbuf = [0u8; 8 + 4];
        sbuf[0..8].copy_from_slice(&1i64.to_le_bytes());
        sbuf[8..12].copy_from_slice(b"pong");
        if call(Syscall::Msgsnd.raw(), a3(id, sbuf.as_ptr() as u64, 4, 0)) != Some(0) {
            return Err("setup: msgsnd failed");
        }
        // msgtyp = 0 (any), msgsz = 4.
        let mut rbuf = [0u8; 8 + 4];
        let r = call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: id,
                arg1: rbuf.as_mut_ptr() as u64,
                arg2: 4,
                arg3: 0,
                arg4: IPC_NOWAIT,
                ..Default::default()
            },
        );
        if r.status != SyscallReturn::OK {
            return Err("msgrcv returned non-Ok status");
        }
        if r.value as i64 != 4 {
            return Err("msgrcv should return the 4-byte payload length");
        }
        if &rbuf[8..12] == b"pong" {
            Ok(())
        } else {
            Err("msgrcv payload mismatch")
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgrcv_pos);

fn smoke_abi_ipc_msgrcv_neg() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        // Empty queue (no msgsnd) → ENOMSG (non-blocking).
        let mut rbuf = [0u8; 8 + 4];
        let r = call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: id,
                arg1: rbuf.as_mut_ptr() as u64,
                arg2: 4,
                arg3: 0,
                arg4: IPC_NOWAIT,
                ..Default::default()
            },
        );
        if r.status == SyscallReturn::OK && r.value as i64 == ENOMSG {
            Ok(())
        } else {
            Err("msgrcv on an empty queue must be ENOMSG (-42)")
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgrcv_neg);

fn smoke_abi_ipc_msgrcv_size_and_fault_order() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        let mut sent = [0u8; 12];
        sent[..8].copy_from_slice(&7i64.to_le_bytes());
        sent[8..].copy_from_slice(b"data");
        if call(Syscall::Msgsnd.raw(), a3(id, sent.as_ptr() as u64, 4, 0)) != Some(0) {
            return Err("setup: msgsnd failed");
        }

        let mut short = [0u8; 10];
        let recv = |ptr, size, flags| {
            call_raw(
                Syscall::Msgrcv.raw(),
                SyscallArgs {
                    arg0: id,
                    arg1: ptr,
                    arg2: size,
                    arg3: 0,
                    arg4: flags,
                    ..Default::default()
                },
            )
        };
        if recv(short.as_mut_ptr() as u64, 2, 0).value as i64 != E2BIG {
            return Err("oversize msgrcv without MSG_NOERROR must return E2BIG");
        }
        if recv(BAD_PTR, 4, 0).value as i64 != EFAULT {
            return Err("selected-message copyout fault must return EFAULT");
        }
        let mut full = [0u8; 12];
        if recv(full.as_mut_ptr() as u64, 4, IPC_NOWAIT).value as i64 != ENOMSG {
            return Err("ordinary msgrcv EFAULT must consume the selected message");
        }

        // E2BIG remains non-destructive: the original message is still first.
        if call(Syscall::Msgsnd.raw(), a3(id, sent.as_ptr() as u64, 4, 0)) != Some(0) {
            return Err("setup: replacement msgsnd failed");
        }
        let r = recv(full.as_mut_ptr() as u64, 4, IPC_NOWAIT);
        if r.value as i64 != 4 || &full[8..] != b"data" {
            return Err("E2BIG must leave the queued message available");
        }

        // MSG_NOERROR permits truncation and removal.
        if call(Syscall::Msgsnd.raw(), a3(id, sent.as_ptr() as u64, 4, 0)) != Some(0) {
            return Err("setup: second msgsnd failed");
        }
        let mut truncated = [0u8; 10];
        let r = recv(truncated.as_mut_ptr() as u64, 2, IPC_NOWAIT | MSG_NOERROR);
        if r.value as i64 != 2 || &truncated[8..] != b"da" {
            return Err("MSG_NOERROR must truncate to msgsz and return copied length");
        }
        if recv(full.as_mut_ptr() as u64, 4, IPC_NOWAIT).value as i64 != ENOMSG {
            return Err("successful MSG_NOERROR receive must dequeue the message");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgrcv_size_and_fault_order);

fn smoke_abi_ipc_msgrcv_copy_fault_is_non_destructive() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        let mut sent = [0u8; 12];
        sent[..8].copy_from_slice(&11i64.to_le_bytes());
        sent[8..].copy_from_slice(b"copy");
        if call(Syscall::Msgsnd.raw(), a3(id, sent.as_ptr() as u64, 4, 0)) != Some(0) {
            return Err("setup: msgsnd failed");
        }
        let recv = |ptr, flags| {
            call_raw(
                Syscall::Msgrcv.raw(),
                SyscallArgs {
                    arg0: id,
                    arg1: ptr,
                    arg2: 4,
                    arg3: 0,
                    arg4: flags,
                    ..Default::default()
                },
            )
        };
        let invalid = call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: 987_654,
                arg1: BAD_PTR,
                arg2: 4,
                arg3: 0,
                arg4: IPC_NOWAIT | MSG_COPY,
                ..Default::default()
            },
        );
        if invalid.value as i64 != EFAULT {
            return Err("MSG_COPY must fault its scratch import before queue lookup");
        }
        if recv(BAD_PTR, IPC_NOWAIT | MSG_COPY).value as i64 != EFAULT {
            return Err("MSG_COPY bad output must return EFAULT");
        }
        let mut copied = [0u8; 12];
        let copy_result = recv(copied.as_mut_ptr() as u64, IPC_NOWAIT | MSG_COPY);
        if copy_result.value as i64 != 4
            || copied[..8] != 11i64.to_le_bytes()
            || &copied[8..] != b"copy"
        {
            return Err("MSG_COPY must return the selected message without dequeueing it");
        }
        let mut short = [0u8; 10];
        let oversized_copy = call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: id,
                arg1: short.as_mut_ptr() as u64,
                arg2: 2,
                arg3: 0,
                arg4: IPC_NOWAIT | MSG_COPY | MSG_NOERROR,
                ..Default::default()
            },
        );
        if oversized_copy.value as i64 != EINVAL {
            return Err("oversize MSG_COPY|MSG_NOERROR must return EINVAL");
        }
        let mut full = [0u8; 12];
        let r = recv(full.as_mut_ptr() as u64, IPC_NOWAIT);
        if r.value as i64 != 4 || full[..8] != 11i64.to_le_bytes() || &full[8..] != b"copy" {
            return Err("MSG_COPY EFAULT must leave the selected message queued");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ipc_msgrcv_copy_fault_is_non_destructive
);

fn smoke_abi_ipc_msgrcv_blocking_retry() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        let mut received = [0u8; 12];
        let args = SyscallArgs {
            arg0: id,
            arg1: received.as_mut_ptr() as u64,
            arg2: 4,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        if call_raw(Syscall::Msgrcv.raw(), args).value != 0xDEAD {
            return Err("blocking msgrcv fabricated ENOMSG/EAGAIN in an empty queue");
        }

        // Publish from a distinct task so the receiver's staged wait remains
        // keyed to its original task, as it is for a real blocked process.
        set_task(FAKE_TASK + 1);
        let mut sent = [0u8; 12];
        sent[..8].copy_from_slice(&9i64.to_le_bytes());
        sent[8..].copy_from_slice(b"wake");
        if call(Syscall::Msgsnd.raw(), a3(id, sent.as_ptr() as u64, 4, 0)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("setup: peer msgsnd failed");
        }
        set_task(FAKE_TASK);
        let retried = call_raw(Syscall::Msgrcv.raw(), args);
        if retried.value as i64 != 4 || received[..8] != 9i64.to_le_bytes() {
            return Err("blocked msgrcv did not retry after message publication");
        }
        if &received[8..] != b"wake" {
            return Err("retried msgrcv copied the wrong payload");
        }

        // Linux's IPC_SET path wakes sleeping receivers through an internal
        // EAGAIN sentinel, rechecks the queue, and does not expose EAGAIN when
        // the receive still needs to block.
        if call_raw(Syscall::Msgrcv.raw(), args).value != 0xDEAD {
            return Err("second blocking msgrcv did not remain staged");
        }
        let mut update = [0u8; 120];
        update[20..24].copy_from_slice(&0o600u32.to_ne_bytes());
        update[88..96].copy_from_slice(&16384u64.to_ne_bytes());
        if call(
            Syscall::Msgctl.raw(),
            a2(id, IPC_SET, update.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("msgctl IPC_SET failed while a receiver was staged");
        }
        if call_raw(Syscall::Msgrcv.raw(), args).value != 0xDEAD {
            return Err("IPC_SET leaked its internal EAGAIN retry sentinel");
        }
        set_task(FAKE_TASK + 1);
        sent[8..].copy_from_slice(b"next");
        if call(Syscall::Msgsnd.raw(), a3(id, sent.as_ptr() as u64, 4, 0)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("setup: second peer msgsnd failed");
        }
        set_task(FAKE_TASK);
        if call_raw(Syscall::Msgrcv.raw(), args).value as i64 != 4 || &received[8..] != b"next" {
            return Err("IPC_SET retry did not remain wakeable by a later sender");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_msgrcv_blocking_retry
);

/// Message waits retain queue transitions across the publication-to-waker
/// window and own only one scheduler wake slot. Queue removal publishes EIDRM
/// through that same record before the queue becomes unresolvable.
fn smoke_abi_ipc_msg_wait_waker_handoff_and_rmid() -> TestResult {
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicU32, Ordering};

    struct CountWake(AtomicU32);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    with_setup(|| {
        const RECEIVER: u64 = FAKE_TASK + 31;
        const SENDER: u64 = FAKE_TASK + 32;
        let id = make_msgq()?;
        let unrelated = make_msgq()?;
        let mut out = [0u8; 9];
        let recv_args = SyscallArgs {
            arg0: id,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };

        set_task(RECEIVER);
        if call_raw(Syscall::Msgrcv.raw(), recv_args).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("message receiver did not publish its blocked wait");
        }
        let wakes = Arc::new(CountWake(AtomicU32::new(0)));
        let waker = core::task::Waker::from(Arc::clone(&wakes));
        if crate::sysvipc::register_msg_wait_waker(RECEIVER, waker.clone())
            != crate::sysvipc::MsgParkState::Pending
            || crate::sysvipc::register_msg_wait_waker(RECEIVER, waker)
                != crate::sysvipc::MsgParkState::Pending
        {
            set_task(FAKE_TASK);
            return Err("message wait rejected durable waker registration");
        }

        set_task(SENDER);
        let mut msg = [0u8; 9];
        msg[..8].copy_from_slice(&5i64.to_ne_bytes());
        msg[8] = b'x';

        // Activity and removal on another queue must not scan, mark, or wake
        // this queue's receiver. This is the behavioral half of the per-queue
        // lock contract; the lock-holding test below checks independent
        // progress directly.
        if call(
            Syscall::Msgsnd.raw(),
            a3(unrelated, msg.as_ptr() as u64, 1, IPC_NOWAIT),
        ) != Some(0)
        {
            set_task(FAKE_TASK);
            return Err("unrelated sender setup failed");
        }
        let mut unrelated_out = [0u8; 9];
        if call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: unrelated,
                arg1: unrelated_out.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                arg4: IPC_NOWAIT,
                ..Default::default()
            },
        )
        .value as i64
            != 1
            || unrelated_out != msg
            || call(Syscall::Msgctl.raw(), a2(unrelated, IPC_RMID, 0)) != Some(0)
        {
            set_task(FAKE_TASK);
            return Err("unrelated queue traffic or cleanup failed");
        }
        if wakes.0.load(Ordering::Relaxed) != 0 {
            set_task(FAKE_TASK);
            return Err("unrelated queue activity woke this queue's receiver");
        }

        if call(Syscall::Msgsnd.raw(), a3(id, msg.as_ptr() as u64, 1, 0)) != Some(0) {
            set_task(FAKE_TASK);
            return Err("sender failed to publish receiver readiness");
        }
        if wakes.0.load(Ordering::Relaxed) != 1 {
            set_task(FAKE_TASK);
            return Err("message transition produced a lost or duplicate wake");
        }
        // `ready` is retained after the waker is consumed. A poll that races
        // after publication must re-execute immediately rather than sleep.
        let late = core::task::Waker::from(Arc::new(CountWake(AtomicU32::new(0))));
        if crate::sysvipc::register_msg_wait_waker(RECEIVER, late)
            != crate::sysvipc::MsgParkState::Ready
        {
            set_task(FAKE_TASK);
            return Err("message readiness was lost before late waker registration");
        }
        set_task(RECEIVER);
        if call_raw(Syscall::Msgrcv.raw(), recv_args).value as i64 != 1 || out[8] != b'x' {
            set_task(FAKE_TASK);
            return Err("awakened message receiver did not consume the publication");
        }

        // A second empty receive is linked before RMID. The removal and EIDRM
        // publication are one state transaction, including the late-register
        // case where no waker existed at removal time.
        if call_raw(Syscall::Msgrcv.raw(), recv_args).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("second message receive did not block");
        }
        set_task(FAKE_TASK);
        if call(Syscall::Msgctl.raw(), a2(id, IPC_RMID, 0)) != Some(0) {
            return Err("message queue removal failed");
        }
        let removed = core::task::Waker::from(Arc::new(CountWake(AtomicU32::new(0))));
        if crate::sysvipc::register_msg_wait_waker(RECEIVER, removed)
            != crate::sysvipc::MsgParkState::Ready
        {
            return Err("RMID terminal state was not retained for late registration");
        }
        set_task(RECEIVER);
        if call_raw(Syscall::Msgrcv.raw(), recv_args).value as i64 != EIDRM {
            set_task(FAKE_TASK);
            return Err("RMID waiter observed EINVAL instead of EIDRM");
        }
        set_task(FAKE_TASK);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_msg_wait_waker_handoff_and_rmid
);

/// More blocked receivers than the old fixed wait pool held (two records per
/// task the scheduler could admit) all park on one queue, and all see EIDRM
/// when it is removed. Linux links each blocked `msgrcv`'s `msg_receiver`
/// from the receiver's own stack (`do_msgrcv`), so it has no pool to run out
/// of; with task admission sized from RAM neither may this.
fn smoke_abi_ipc_msg_waits_have_no_pool_capacity() -> TestResult {
    const RECEIVERS: u64 = 2100;
    const FIRST: u64 = FAKE_TASK + 0x10_0000;
    with_setup(|| {
        let id = make_msgq()?;
        let mut out = [0u8; 9];
        let recv_args = SyscallArgs {
            arg0: id,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        let mut blocked = 0;
        for receiver in FIRST..FIRST + RECEIVERS {
            set_task(receiver);
            if call_raw(Syscall::Msgrcv.raw(), recv_args).value != 0xDEAD {
                break;
            }
            blocked += 1;
        }
        set_task(FAKE_TASK);
        let removed = call(Syscall::Msgctl.raw(), a2(id, IPC_RMID, 0)) == Some(0);
        let mut eidrm = 0;
        for receiver in FIRST..FIRST + blocked {
            set_task(receiver);
            if call_raw(Syscall::Msgrcv.raw(), recv_args).value as i64 == EIDRM {
                eidrm += 1;
            }
        }
        set_task(FAKE_TASK);
        if blocked != RECEIVERS {
            return Err("a blocked msgrcv past the old wait pool was not published");
        }
        if !removed {
            return Err("message queue removal failed");
        }
        if eidrm != RECEIVERS {
            return Err("a blocked receiver did not see EIDRM after removal");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_capacity",
    smoke_abi_ipc_msg_waits_have_no_pool_capacity
);

/// Full-queue senders use the same queue-local publication protocol as
/// receivers: one retained waker, EIDRM on removal, and a reusable task slot
/// after the terminal result is consumed.
fn smoke_abi_ipc_msg_sender_waker_rmid_and_slot_reuse() -> TestResult {
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicU32, Ordering};

    struct CountWake(AtomicU32);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    with_setup(|| {
        const BLOCKED: u64 = FAKE_TASK + 41;
        let id = make_msgq()?;
        let mut update = [0u8; 120];
        update[20..24].copy_from_slice(&0o600u32.to_ne_bytes());
        update[88..96].copy_from_slice(&1u64.to_ne_bytes());
        if call(
            Syscall::Msgctl.raw(),
            a2(id, IPC_SET, update.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setup: failed to set one-byte message capacity");
        }

        let mut msg = [0u8; 9];
        msg[..8].copy_from_slice(&7i64.to_ne_bytes());
        msg[8] = b's';
        if call(
            Syscall::Msgsnd.raw(),
            a3(id, msg.as_ptr() as u64, 1, IPC_NOWAIT),
        ) != Some(0)
        {
            return Err("setup: failed to fill one-byte message queue");
        }

        set_task(BLOCKED);
        let send_args = a3(id, msg.as_ptr() as u64, 1, 0);
        // The direct ABI harness has no schedulable UserTaskCtx, so a real
        // blocking msgsnd deliberately falls back to EAGAIN there. Publish
        // and recheck the exact retained record through the kernel-test hook;
        // the ordinary syscall below still consumes its terminal result.
        crate::sysvipc::__test_stage_msg_send(id, 7, b"s", 0);
        if !crate::sysvipc::__test_reblock_staged_msg_send(id) {
            set_task(FAKE_TASK);
            return Err("full-queue sender wait did not survive a recheck");
        }
        let wakes = Arc::new(CountWake(AtomicU32::new(0)));
        let waker = core::task::Waker::from(Arc::clone(&wakes));
        if crate::sysvipc::register_msg_wait_waker(BLOCKED, waker.clone())
            != crate::sysvipc::MsgParkState::Pending
            || crate::sysvipc::register_msg_wait_waker(BLOCKED, waker)
                != crate::sysvipc::MsgParkState::Pending
        {
            set_task(FAKE_TASK);
            return Err("blocked sender rejected deduplicated waker registration");
        }

        set_task(FAKE_TASK);
        if call(Syscall::Msgctl.raw(), a2(id, IPC_RMID, 0)) != Some(0) {
            return Err("sender-wait queue removal failed");
        }
        if wakes.0.load(Ordering::Relaxed) != 1 {
            return Err("RMID produced a lost or duplicate sender wake");
        }
        let late = core::task::Waker::from(Arc::new(CountWake(AtomicU32::new(0))));
        if crate::sysvipc::register_msg_wait_waker(BLOCKED, late)
            != crate::sysvipc::MsgParkState::Ready
        {
            return Err("sender RMID state was lost before late registration");
        }
        set_task(BLOCKED);
        if call_raw(Syscall::Msgsnd.raw(), send_args).value as i64 != EIDRM {
            set_task(FAKE_TASK);
            return Err("removed blocked sender observed an errno other than EIDRM");
        }
        if crate::sysvipc::register_msg_wait_waker(
            BLOCKED,
            core::task::Waker::from(Arc::new(CountWake(AtomicU32::new(0)))),
        ) != crate::sysvipc::MsgParkState::NotWaiting
        {
            set_task(FAKE_TASK);
            return Err("terminal sender wait remained linked after EIDRM consumption");
        }

        // Reuse the same task for a receiver on another queue. Recycled wait
        // slots must not hide the new wait or retain the removed queue.
        set_task(FAKE_TASK);
        let replacement = make_msgq()?;
        let mut out = [0u8; 9];
        let recv_args = SyscallArgs {
            arg0: replacement,
            arg1: out.as_mut_ptr() as u64,
            arg2: 1,
            arg3: 0,
            arg4: 0,
            ..Default::default()
        };
        set_task(BLOCKED);
        if call_raw(Syscall::Msgrcv.raw(), recv_args).value != 0xDEAD {
            set_task(FAKE_TASK);
            return Err("reused task slot did not publish a receiver wait");
        }
        let reused_wakes = Arc::new(CountWake(AtomicU32::new(0)));
        if crate::sysvipc::register_msg_wait_waker(
            BLOCKED,
            core::task::Waker::from(Arc::clone(&reused_wakes)),
        ) != crate::sysvipc::MsgParkState::Pending
        {
            set_task(FAKE_TASK);
            return Err("reused task slot rejected its receiver waker");
        }
        set_task(FAKE_TASK);
        if call(
            Syscall::Msgsnd.raw(),
            a3(replacement, msg.as_ptr() as u64, 1, 0),
        ) != Some(0)
            || reused_wakes.0.load(Ordering::Relaxed) != 1
        {
            return Err("reused task slot was not woken by its new queue");
        }
        set_task(BLOCKED);
        if call_raw(Syscall::Msgrcv.raw(), recv_args).value as i64 != 1 || out != msg {
            set_task(FAKE_TASK);
            return Err("reused task slot received the wrong queue publication");
        }
        set_task(FAKE_TASK);
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_msg_sender_waker_rmid_and_slot_reuse
);

fn smoke_abi_ipc_msg_sender_wakes_only_for_sufficient_capacity() -> TestResult {
    use alloc::task::Wake;
    use core::sync::atomic::{AtomicU32, Ordering};

    struct CountWake(AtomicU32);
    impl Wake for CountWake {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }

        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    with_setup(|| {
        const BLOCKED: u64 = FAKE_TASK + 42;
        let id = make_msgq()?;
        let mut update = [0u8; 120];
        update[20..24].copy_from_slice(&0o600u32.to_ne_bytes());
        update[88..96].copy_from_slice(&3u64.to_ne_bytes());
        if call(
            Syscall::Msgctl.raw(),
            a2(id, IPC_SET, update.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setup: failed to set three-byte message capacity");
        }

        for byte in b"abc" {
            let mut msg = [0u8; 9];
            msg[..8].copy_from_slice(&1i64.to_ne_bytes());
            msg[8] = *byte;
            if call(
                Syscall::Msgsnd.raw(),
                a3(id, msg.as_ptr() as u64, 1, IPC_NOWAIT),
            ) != Some(0)
            {
                return Err("setup: failed to fill three-byte message queue");
            }
        }

        set_task(BLOCKED);
        crate::sysvipc::__test_stage_msg_send(id, 9, b"zz", 0);
        let wakes = Arc::new(CountWake(AtomicU32::new(0)));
        if crate::sysvipc::register_msg_wait_waker(
            BLOCKED,
            core::task::Waker::from(Arc::clone(&wakes)),
        ) != crate::sysvipc::MsgParkState::Pending
        {
            set_task(FAKE_TASK);
            return Err("capacity waiter rejected its sender waker");
        }

        // A woken sender temporarily owns its payload while it rechecks the
        // queue, but remains linked so a concurrent IPC_RMID can publish
        // EIDRM. A receive may scan the waiter during that window; it must
        // neither panic on the absent retained payload nor duplicate the wake.
        if !crate::sysvipc::__test_notify_while_msg_send_rechecks(id) {
            set_task(FAKE_TASK);
            return Err("sender recheck notification setup failed");
        }
        if wakes.0.load(Ordering::Relaxed) != 0 {
            set_task(FAKE_TASK);
            return Err("sender recheck notification queued a duplicate wake");
        }

        let mut out = [0u8; 10];
        let recv = SyscallArgs {
            arg0: id,
            arg1: out.as_mut_ptr() as u64,
            arg2: 2,
            arg3: 0,
            arg4: IPC_NOWAIT,
            ..Default::default()
        };
        set_task(FAKE_TASK);
        if call_raw(Syscall::Msgrcv.raw(), recv).value as i64 != 1 {
            return Err("setup: first capacity receive failed");
        }
        if wakes.0.load(Ordering::Relaxed) != 0 {
            return Err("sender woke before enough byte capacity was available");
        }
        if call_raw(Syscall::Msgrcv.raw(), recv).value as i64 != 1 {
            return Err("setup: second capacity receive failed");
        }
        if wakes.0.load(Ordering::Relaxed) != 1 {
            return Err("sender was not woken exactly once when its message fit");
        }

        let mut ignored_user_msg = [0u8; 10];
        ignored_user_msg[..8].copy_from_slice(&77i64.to_ne_bytes());
        ignored_user_msg[8..].copy_from_slice(b"xx");
        set_task(BLOCKED);
        if call(
            Syscall::Msgsnd.raw(),
            a3(id, ignored_user_msg.as_ptr() as u64, 2, 0),
        ) != Some(0)
        {
            set_task(FAKE_TASK);
            return Err("capacity wake did not let the staged sender commit");
        }
        set_task(FAKE_TASK);
        if call_raw(Syscall::Msgrcv.raw(), recv).value as i64 != 1
            || call_raw(Syscall::Msgrcv.raw(), recv).value as i64 != 2
            || i64::from_ne_bytes(out[..8].try_into().unwrap()) != 9
            || &out[8..] != b"zz"
        {
            return Err("capacity wake lost or replaced the staged sender payload");
        }
        if call(Syscall::Msgctl.raw(), a2(id, IPC_RMID, 0)) != Some(0) {
            return Err("capacity wake queue cleanup failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_msg_sender_wakes_only_for_sufficient_capacity
);

fn smoke_abi_ipc_msgrcv_negative_selects_lowest_type() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        for (mtype, byte) in [(3i64, b'3'), (1, b'1'), (2, b'2')] {
            let mut msg = [0u8; 9];
            msg[..8].copy_from_slice(&mtype.to_le_bytes());
            msg[8] = byte;
            if call(Syscall::Msgsnd.raw(), a3(id, msg.as_ptr() as u64, 1, 0)) != Some(0) {
                return Err("setup: typed msgsnd failed");
            }
        }
        let mut out = [0u8; 9];
        let r = call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: id,
                arg1: out.as_mut_ptr() as u64,
                arg2: 1,
                arg3: (-3i64) as u64,
                arg4: IPC_NOWAIT,
                ..Default::default()
            },
        );
        if r.value as i64 != 1
            || i64::from_le_bytes(out[..8].try_into().unwrap()) != 1
            || out[8] != b'1'
        {
            return Err("negative msgtyp must select the lowest eligible type");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_ipc_msgrcv_negative_selects_lowest_type
);

// msgrcv type selection with the transactional output path: send mtype 3 then
// mtype 1; msgtyp=1 must skip the type-3 message and deliver the type-1 one,
// writing the mtype header and payload correctly.
fn smoke_abi_ipc_msgrcv_type_select() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        // Send type 3 = "three", then type 1 = "one!".
        let mut s3 = [0u8; 8 + 5];
        s3[0..8].copy_from_slice(&3i64.to_le_bytes());
        s3[8..13].copy_from_slice(b"three");
        if call(Syscall::Msgsnd.raw(), a3(id, s3.as_ptr() as u64, 5, 0)) != Some(0) {
            return Err("setup: msgsnd type 3 failed");
        }
        let mut s1 = [0u8; 8 + 4];
        s1[0..8].copy_from_slice(&1i64.to_le_bytes());
        s1[8..12].copy_from_slice(b"one!");
        if call(Syscall::Msgsnd.raw(), a3(id, s1.as_ptr() as u64, 4, 0)) != Some(0) {
            return Err("setup: msgsnd type 1 failed");
        }
        // msgtyp = 1 → first message of exactly type 1 (skips the type-3 head).
        let mut rbuf = [0xEEu8; 8 + 8];
        let r = call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: id,
                arg1: rbuf.as_mut_ptr() as u64,
                arg2: 8,
                arg3: 1, // msgtyp
                arg4: 0,
                ..Default::default()
            },
        );
        if r.status != SyscallReturn::OK || r.value as i64 != 4 {
            return Err("msgrcv(msgtyp=1) should return the 4-byte type-1 payload");
        }
        if i64::from_le_bytes(rbuf[0..8].try_into().unwrap()) != 1 {
            return Err("msgrcv wrote the wrong mtype header");
        }
        if &rbuf[8..12] != b"one!" {
            return Err("msgrcv delivered the wrong (type-3) message body");
        }
        // The type-3 message must still be queued: a msgtyp=0 recv gets it.
        let mut r2 = [0u8; 8 + 8];
        let g = call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: id,
                arg1: r2.as_mut_ptr() as u64,
                arg2: 8,
                arg3: 0,
                arg4: 0,
                ..Default::default()
            },
        );
        if g.value as i64 != 5 || &r2[8..13] != b"three" {
            return Err("the skipped type-3 message was not left on the queue");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgrcv_type_select);

// ── Msgctl ──────────────────────────────────────────────────────────

fn smoke_abi_ipc_msgctl_pos() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        // IPC_RMID on a live queue → 0.
        match call(Syscall::Msgctl.raw(), a2(id, IPC_RMID, 0)) {
            Some(0) => Ok(()),
            _ => Err("msgctl IPC_RMID on a live queue should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgctl_pos);

fn smoke_abi_ipc_msgctl_neg() -> TestResult {
    with_setup(|| {
        // IPC_RMID on a non-existent id → EINVAL.
        match call(Syscall::Msgctl.raw(), a2(987654, IPC_RMID, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("msgctl IPC_RMID on a bad id must be EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgctl_neg);

fn smoke_abi_ipc_msgctl_capacity_stat_and_rmid() -> TestResult {
    with_setup(|| {
        let id = make_msgq()?;
        let mut update = [0u8; 120];
        update[20..24].copy_from_slice(&0o600u32.to_ne_bytes());
        update[88..96].copy_from_slice(&1u64.to_ne_bytes());
        if call(Syscall::Msgctl.raw(), a2(987_654, IPC_SET, BAD_PTR)) != Some(EFAULT) {
            return Err("msgctl IPC_SET must import the full struct before id lookup");
        }
        if call(
            Syscall::Msgctl.raw(),
            a2(id, IPC_SET, update.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("msgctl IPC_SET qbytes=1 failed");
        }

        let mut msg = [0u8; 9];
        msg[..8].copy_from_slice(&1i64.to_ne_bytes());
        msg[8] = b'x';
        if call(
            Syscall::Msgsnd.raw(),
            a3(id, msg.as_ptr() as u64, 1, IPC_NOWAIT),
        ) != Some(0)
        {
            return Err("first message should fit qbytes=1");
        }
        if call(
            Syscall::Msgsnd.raw(),
            a3(id, msg.as_ptr() as u64, 1, IPC_NOWAIT),
        ) != Some(EAGAIN)
        {
            return Err("full queue IPC_NOWAIT send must return EAGAIN");
        }

        let mut stat = [0u8; 120];
        if call(
            Syscall::Msgctl.raw(),
            a2(id, IPC_STAT, stat.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("msgctl IPC_STAT failed");
        }
        if u64::from_ne_bytes(stat[72..80].try_into().unwrap()) != 1
            || u64::from_ne_bytes(stat[80..88].try_into().unwrap()) != 1
            || u64::from_ne_bytes(stat[88..96].try_into().unwrap()) != 1
        {
            return Err("msgctl IPC_STAT byte/count/qbytes metadata mismatch");
        }

        let mut drained = [0u8; 9];
        let receive = call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: id,
                arg1: drained.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                arg4: IPC_NOWAIT,
                ..Default::default()
            },
        );
        if receive.value as i64 != 1 {
            return Err("capacity-test receive failed");
        }
        if call(
            Syscall::Msgsnd.raw(),
            a3(id, msg.as_ptr() as u64, 1, IPC_NOWAIT),
        ) != Some(0)
        {
            return Err("dequeue did not release message-queue capacity");
        }

        crate::sysvipc::__test_begin_removed_wait(2, id);
        if call(Syscall::Msgctl.raw(), a2(id, IPC_RMID, 0)) != Some(0) {
            return Err("msgctl IPC_RMID failed");
        }
        crate::handlers::raise_signal_pending(crate::handlers::current_task_id(), 10);
        let mut out = [0u8; 9];
        let result = call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: id,
                arg1: out.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                arg4: IPC_NOWAIT,
                ..Default::default()
            },
        );
        if result.value as i64 != EIDRM {
            return Err("message receiver must observe RMID before a simultaneous signal");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_msgctl_capacity_stat_and_rmid);

fn smoke_abi_ipc_msgctl_info_and_indexed_stat() -> TestResult {
    with_setup(|| {
        let read_i32 = |bytes: &[u8], offset: usize| {
            i32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap())
        };
        let mut info = [0u8; 32];
        let _ = call_raw(
            Syscall::Msgctl.raw(),
            a2(0, MSG_INFO, info.as_mut_ptr() as u64),
        );
        let usage_before = (read_i32(&info, 0), read_i32(&info, 4), read_i32(&info, 24));
        let id = make_msgq()?;
        let mut msg = [0u8; 9];
        msg[..8].copy_from_slice(&1i64.to_ne_bytes());
        msg[8] = b'i';
        if call(Syscall::Msgsnd.raw(), a3(id, msg.as_ptr() as u64, 1, 0)) != Some(0) {
            return Err("setup: msgctl info message send failed");
        }
        info.fill(0);
        let _ = call_raw(
            Syscall::Msgctl.raw(),
            a2(id, MSG_INFO, info.as_mut_ptr() as u64),
        );
        if (read_i32(&info, 0), read_i32(&info, 4), read_i32(&info, 24))
            != (usage_before.0 + 1, usage_before.1 + 1, usage_before.2 + 1)
        {
            return Err("msgsnd did not update exact namespace usage");
        }
        info.fill(0);
        let ipc_info = call_raw(
            Syscall::Msgctl.raw(),
            a2(id, IPC_INFO, info.as_mut_ptr() as u64),
        );
        let index = id & IPCMNI_IDX_MASK;
        if ipc_info.value < index
            || read_i32(&info, 0) != 512_000
            || read_i32(&info, 4) != 16_384
            || read_i32(&info, 8) != 8_192
            || read_i32(&info, 12) != 16_384
            || read_i32(&info, 16) != 32_000
            || read_i32(&info, 20) != 16
            || read_i32(&info, 24) != 16_384
            || u16::from_ne_bytes(info[28..30].try_into().unwrap()) != u16::MAX
        {
            return Err("msgctl IPC_INFO did not expose Linux message limits");
        }

        info.fill(0);
        let msg_info = call_raw(
            Syscall::Msgctl.raw(),
            a2(id, MSG_INFO, info.as_mut_ptr() as u64),
        );
        if msg_info.value < index
            || read_i32(&info, 0) < 1
            || read_i32(&info, 4) < 1
            || read_i32(&info, 24) < 1
        {
            return Err("msgctl MSG_INFO did not aggregate live queues/messages/bytes");
        }

        let mut stat = [0u8; 120];
        if call(
            Syscall::Msgctl.raw(),
            a2(index, MSG_STAT, stat.as_mut_ptr() as u64),
        ) != Some(id as i64)
            || u64::from_ne_bytes(stat[72..80].try_into().unwrap()) != 1
            || u64::from_ne_bytes(stat[80..88].try_into().unwrap()) != 1
        {
            return Err("msgctl MSG_STAT did not return the indexed queue and full id");
        }
        stat.fill(0);
        if call(
            Syscall::Msgctl.raw(),
            a2(index, MSG_STAT_ANY, stat.as_mut_ptr() as u64),
        ) != Some(id as i64)
        {
            return Err("msgctl MSG_STAT_ANY did not return the full queue id");
        }
        if call(Syscall::Msgctl.raw(), a2(987_654, MSG_STAT, BAD_PTR)) != Some(EINVAL) {
            return Err("msgctl MSG_STAT must resolve its index before copyout");
        }
        if call(Syscall::Msgctl.raw(), a2(index, MSG_STAT, BAD_PTR)) != Some(EFAULT) {
            return Err("msgctl MSG_STAT bad output must return EFAULT after lookup");
        }
        if call(
            Syscall::Msgctl.raw(),
            a2(u64::from(u32::MAX), IPC_INFO, BAD_PTR),
        ) != Some(EINVAL)
        {
            return Err("negative msgctl id must precede IPC_INFO copyout");
        }
        if call(Syscall::Msgctl.raw(), a2(id, IPC_RMID, 0)) != Some(0) {
            return Err("msgctl info test cleanup failed");
        }
        info.fill(0);
        let _ = call_raw(
            Syscall::Msgctl.raw(),
            a2(id, MSG_INFO, info.as_mut_ptr() as u64),
        );
        if (read_i32(&info, 0), read_i32(&info, 4), read_i32(&info, 24)) != usage_before {
            return Err("msgctl IPC_RMID did not restore exact namespace usage");
        }
        let replacement = make_msgq()?;
        if replacement & IPCMNI_IDX_MASK != index || replacement == id {
            return Err("msgget did not reuse the freed slot with a new sequence id");
        }
        if call(Syscall::Msgctl.raw(), a2(id, IPC_STAT, BAD_PTR)) != Some(EINVAL) {
            return Err("stale message sequence id must return EINVAL before copyout");
        }
        if call(
            Syscall::Msgctl.raw(),
            a2(index, MSG_STAT, stat.as_mut_ptr() as u64),
        ) != Some(replacement as i64)
        {
            return Err("MSG_STAT slot lookup did not return the replacement full id");
        }
        if call(Syscall::Msgctl.raw(), a2(replacement, IPC_RMID, 0)) != Some(0) {
            return Err("replacement message queue cleanup failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_msgctl_info_and_indexed_stat
);

/// MSG_INFO aggregates cheap per-CPU deltas across independently locked
/// queues. MSG_COPY is non-destructive, ordinary receive subtracts exactly
/// once, and RMID subtracts every message still owned by that queue.
fn smoke_abi_ipc_msg_info_aggregates_queue_local_counters() -> TestResult {
    with_setup(|| {
        let read_i32 = |bytes: &[u8], offset: usize| {
            i32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap())
        };
        let snapshot = || {
            let mut info = [0u8; 32];
            let _ = call_raw(
                Syscall::Msgctl.raw(),
                a2(0, MSG_INFO, info.as_mut_ptr() as u64),
            );
            (read_i32(&info, 0), read_i32(&info, 4), read_i32(&info, 24))
        };

        let baseline = snapshot();
        let first = make_msgq()?;
        let second = make_msgq()?;
        let mut one = [0u8; 9];
        one[..8].copy_from_slice(&1i64.to_ne_bytes());
        one[8] = b'a';
        let mut three = [0u8; 11];
        three[..8].copy_from_slice(&2i64.to_ne_bytes());
        three[8..].copy_from_slice(b"bcd");
        if call(Syscall::Msgsnd.raw(), a3(first, one.as_ptr() as u64, 1, 0)) != Some(0)
            || call(
                Syscall::Msgsnd.raw(),
                a3(second, three.as_ptr() as u64, 3, 0),
            ) != Some(0)
        {
            return Err("setup: queue-local counter sends failed");
        }
        if snapshot() != (baseline.0 + 2, baseline.1 + 2, baseline.2 + 4) {
            return Err("MSG_INFO did not aggregate messages from distinct queues");
        }

        let mut copied = [0u8; 11];
        if call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: second,
                arg1: copied.as_mut_ptr() as u64,
                arg2: 3,
                arg3: 0,
                arg4: MSG_COPY | IPC_NOWAIT,
                ..Default::default()
            },
        )
        .value as i64
            != 3
            || copied != three
            || snapshot() != (baseline.0 + 2, baseline.1 + 2, baseline.2 + 4)
        {
            return Err("MSG_COPY changed queue-local namespace counters");
        }

        let mut received = [0u8; 9];
        if call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: first,
                arg1: received.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                arg4: IPC_NOWAIT,
                ..Default::default()
            },
        )
        .value as i64
            != 1
            || received != one
            || snapshot() != (baseline.0 + 2, baseline.1 + 1, baseline.2 + 3)
        {
            return Err("ordinary receive did not subtract its queue-local counters");
        }

        if call(Syscall::Msgctl.raw(), a2(second, IPC_RMID, 0)) != Some(0)
            || snapshot() != (baseline.0 + 1, baseline.1, baseline.2)
        {
            return Err("IPC_RMID did not subtract the removed queue's retained messages");
        }
        if call(Syscall::Msgctl.raw(), a2(first, IPC_RMID, 0)) != Some(0) || snapshot() != baseline
        {
            return Err("queue-local counter cleanup did not restore the baseline");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_msg_info_aggregates_queue_local_counters
);

#[cfg(feature = "kernel-test")]
fn smoke_abi_ipc_distinct_queues_do_not_share_content_lock() -> TestResult {
    with_setup(|| {
        let locked = make_msgq()?;
        let active = make_msgq()?;
        let mut msg = [0u8; 9];
        msg[..8].copy_from_slice(&7i64.to_ne_bytes());
        msg[8] = b'q';
        if crate::sysvipc::__test_msg_queues_lock_independently(locked, active) != Some(true) {
            return Err("distinct message queues did not own independent content locks");
        }
        if crate::sysvipc::__test_msg_queue_indexes_lock_independently(locked, active) != Some(true)
        {
            return Err("distinct message queues did not own independent lookup-index shards");
        }
        if call(
            Syscall::Msgsnd.raw(),
            a3(active, msg.as_ptr() as u64, 1, IPC_NOWAIT),
        ) != Some(0)
        {
            return Err("per-queue lock test send failed");
        }
        let mut received = [0u8; 9];
        if call_raw(
            Syscall::Msgrcv.raw(),
            SyscallArgs {
                arg0: active,
                arg1: received.as_mut_ptr() as u64,
                arg2: 1,
                arg3: 0,
                arg4: IPC_NOWAIT,
                ..Default::default()
            },
        )
        .value
            != 1
            || received != msg
        {
            return Err("per-queue lock test traffic failed");
        }
        if call(Syscall::Msgctl.raw(), a2(locked, IPC_RMID, 0)) != Some(0)
            || call(Syscall::Msgctl.raw(), a2(active, IPC_RMID, 0)) != Some(0)
        {
            return Err("per-queue lock test cleanup failed");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_distinct_queues_do_not_share_content_lock
);

#[cfg(feature = "kernel-test")]
fn smoke_abi_ipc_msgget_limit_is_enospc() -> TestResult {
    struct ResetLimit;
    impl Drop for ResetLimit {
        fn drop(&mut self) {
            crate::sysvipc::__test_set_msg_max_queues(0);
        }
    }

    with_setup(|| {
        let baseline = crate::sysvipc::__test_msg_queue_count();
        crate::sysvipc::__test_set_msg_max_queues(baseline.saturating_add(1));
        let _reset = ResetLimit;
        let id = make_msgq()?;
        if call(Syscall::Msgget.raw(), a1(0, IPC_CREAT)) != Some(ENOSPC) {
            return Err("msgget at MSGMNI must return ENOSPC");
        }
        if call(Syscall::Msgctl.raw(), a2(id, IPC_RMID, 0)) != Some(0) {
            return Err("msgget limit test cleanup failed");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_msgget_limit_is_enospc
);

// ════════════════════════════════════════════════════════════════════
// System V shared memory (linux-compat: sys_shmget_compat / shmat / …)
// ════════════════════════════════════════════════════════════════════

// ── Shmget ──────────────────────────────────────────────────────────
//
// shmget(key, size, shmflg). Backed by the narf-shmem registry (vtable
// installed by a Subsys initcall before the test phase). key != 0 with
// IPC_CREAT allocates a real segment; the returned shmid is positive.

fn smoke_abi_ipc_shmget_pos() -> TestResult {
    with_setup(|| {
        // A private create (key=0, IPC_CREAT) → positive shmid.
        match call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT)) {
            Some(id) if id > 0 => Ok(()),
            Some(v) => {
                let _ = v;
                Err("shmget create returned a non-positive id (vtable wired at boot?)")
            }
            None => Err("shmget returned non-Ok status (shmem vtable absent)"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmget_pos);

fn smoke_abi_ipc_shmget_neg() -> TestResult {
    with_setup(|| {
        // A non-zero key that does not exist and no IPC_CREAT → ENOENT.
        // This path returns before the vtable is consulted, so it is
        // deterministic regardless of shmem wiring.
        match call(Syscall::Shmget.raw(), a2(0x6161, 4096, 0)) {
            Some(v) if v == ENOENT => Ok(()),
            _ => Err("shmget of a missing key without IPC_CREAT must be ENOENT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmget_neg);

// `ipc/shm.c::newseg` inspects SHM_HUGETLB only on the create path, after the
// size EINVAL and both namespace ENOSPC gates:
//     if (shmflg & SHM_HUGETLB) {
//             hs = hstate_sizelog((shmflg >> SHM_HUGE_SHIFT) & SHM_HUGE_MASK);
//             if (!hs) { error = -EINVAL; goto no_file; }
// NARF has no huge-page backing, so it takes the !hs arm the way a kernel
// built without CONFIG_HUGETLB_PAGE does. Silently returning a 4 KiB-backed
// segment instead would leave a caller that asked for huge pages with no
// error and no huge pages.
fn smoke_abi_ipc_shmget_hugetlb_and_flag_width() -> TestResult {
    with_setup(|| {
        const HUGE_KEY: u64 = 0x51_2001;

        if call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | SHM_HUGETLB)) != Some(EINVAL) {
            return Err("shmget SHM_HUGETLB must be EINVAL, not a silent 4 KiB segment");
        }
        // The flag lives in newseg, so ipcget_public's ENOENT for a missing
        // key still outranks it — order, not just value.
        if call(Syscall::Shmget.raw(), a2(HUGE_KEY, 4096, SHM_HUGETLB)) != Some(ENOENT) {
            return Err("SHM_HUGETLB must not preempt ipcget_public's ENOENT");
        }

        // Positive paths that must stay open. SHM_NORESERVE only steers
        // Linux's accounting, so it is accepted-and-ignored on both sides.
        let id = call(
            Syscall::Shmget.raw(),
            a2(HUGE_KEY, 4096, IPC_CREAT | SHM_NORESERVE | 0o600),
        )
        .filter(|id| *id > 0)
        .ok_or("SHM_NORESERVE create was rejected")? as u64;
        // An existing key resolves through ipc_findkey and never reaches
        // newseg, so SHM_HUGETLB on a lookup still returns the id.
        if call(
            Syscall::Shmget.raw(),
            a2(HUGE_KEY, 4096, SHM_HUGETLB | 0o600),
        ) != Some(id as i64)
        {
            return Err("SHM_HUGETLB on an existing-key lookup must return the id");
        }
        // shmflg is a C int. Junk above bit 31 in the argument register is
        // not part of it and must not reach any flag test.
        if call(
            Syscall::Shmget.raw(),
            a2(HUGE_KEY, 4096, (1u64 << 40) | 0o600),
        ) != Some(id as i64)
        {
            return Err("shmget honoured shmflg bits above the 32-bit int");
        }

        if call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0)) != Some(0) {
            return Err("hugetlb/flag-width test cleanup failed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmget_hugetlb_and_flag_width);

/// Real SysV objects are scoped by the current IPC namespace. Namespace
/// inheritance shares all three tables by reference, while CLONE_NEWIPC's
/// fresh namespace may reuse the same numeric ids without aliasing them.
#[cfg(feature = "container")]
fn smoke_abi_sysvipc_namespace_share_and_isolation() -> TestResult {
    with_setup(|| {
        crate::namespaces::__test_reset_all();
        let result = (|| {
            const SHARED_TASK: u64 = FAKE_TASK + 1;
            const FRESH_TASK: u64 = FAKE_TASK + 2;
            const SEM_KEY: u64 = 0x51_1001;
            const MSG_KEY: u64 = 0x51_1002;
            const SHM_KEY: u64 = 0x51_1003;

            crate::namespaces::unshare_ipc(FAKE_TASK);
            let shared_ns = crate::namespaces::current_ipc_ns(FAKE_TASK)
                .ok_or("setup: initial private IPC namespace missing")?;

            set_task(FAKE_TASK);
            // A successful *get returns the id (>= 0); an error is a negative
            // errno. The FIRST object created in a fresh IPC namespace lands in
            // slot 0 with sequence 0, whose Linux-style public id is exactly 0
            // (see IpcIdTable::allocate) — the same value Linux's ipc_buildid
            // yields — so accept 0 as a valid id, not just > 0.
            let sem_a = call(Syscall::Semget.raw(), a2(SEM_KEY, 1, IPC_CREAT | 0o600))
                .filter(|id| *id >= 0)
                .ok_or("setup: namespace-A semget failed")? as u64;
            if call(Syscall::Semctl.raw(), a3(sem_a, 0, SETVAL, 7)) != Some(0) {
                return Err("setup: namespace-A SETVAL failed");
            }
            let msg_a = call(Syscall::Msgget.raw(), a1(MSG_KEY, IPC_CREAT | 0o600))
                .filter(|id| *id >= 0)
                .ok_or("setup: namespace-A msgget failed")? as u64;
            let shm_a = call(Syscall::Shmget.raw(), a2(SHM_KEY, 4096, IPC_CREAT | 0o600))
                .filter(|id| *id >= 0)
                .ok_or("setup: namespace-A shmget failed")? as u64;

            crate::namespaces::setns_ipc(SHARED_TASK, shared_ns);
            set_task(SHARED_TASK);
            if call(Syscall::Semget.raw(), a2(SEM_KEY, 1, 0)) != Some(sem_a as i64)
                || call(Syscall::Semctl.raw(), a3(sem_a, 0, GETVAL, 0)) != Some(7)
                || call(Syscall::Msgget.raw(), a1(MSG_KEY, 0)) != Some(msg_a as i64)
                || call(Syscall::Shmget.raw(), a2(SHM_KEY, 0, 0)) != Some(shm_a as i64)
            {
                return Err("inherited IPC namespace did not share all SysV tables");
            }

            crate::namespaces::unshare_ipc(FRESH_TASK);
            set_task(FRESH_TASK);
            if call(Syscall::Semget.raw(), a2(SEM_KEY, 1, 0)) != Some(ENOENT)
                || call(Syscall::Msgget.raw(), a1(MSG_KEY, 0)) != Some(ENOENT)
                || call(Syscall::Shmget.raw(), a2(SHM_KEY, 0, 0)) != Some(ENOENT)
            {
                return Err("fresh IPC namespace leaked a SysV key from its parent");
            }
            let sem_c = call(Syscall::Semget.raw(), a2(SEM_KEY, 1, IPC_CREAT | 0o600))
                .ok_or("fresh namespace semget failed")? as u64;
            let msg_c = call(Syscall::Msgget.raw(), a1(MSG_KEY, IPC_CREAT | 0o600))
                .ok_or("fresh namespace msgget failed")? as u64;
            let shm_c = call(Syscall::Shmget.raw(), a2(SHM_KEY, 8192, IPC_CREAT | 0o600))
                .ok_or("fresh namespace shmget failed")? as u64;
            if sem_c != sem_a || msg_c != msg_a || shm_c != shm_a {
                return Err("fresh IPC namespace did not use an independent per-family id space");
            }
            if call(Syscall::Semctl.raw(), a3(sem_c, 0, GETVAL, 0)) != Some(0) {
                return Err("same numeric semid aliased the parent namespace's semaphore");
            }
            let mut fresh_stat = [0u8; 112];
            if call(
                Syscall::Shmctl.raw(),
                a2(shm_c, IPC_STAT, fresh_stat.as_mut_ptr() as u64),
            ) != Some(0)
                || u64::from_ne_bytes(fresh_stat[48..56].try_into().unwrap()) != 8192
            {
                return Err("same numeric shmid aliased the parent namespace's segment");
            }
            let _ = call(Syscall::Semctl.raw(), a3(sem_c, 0, IPC_RMID, 0));
            let _ = call(Syscall::Msgctl.raw(), a2(msg_c, IPC_RMID, 0));
            let _ = call(Syscall::Shmctl.raw(), a2(shm_c, IPC_RMID, 0));

            set_task(SHARED_TASK);
            let mut shared_stat = [0u8; 112];
            if call(Syscall::Semctl.raw(), a3(sem_a, 0, GETVAL, 0)) != Some(7)
                || call(Syscall::Msgget.raw(), a1(MSG_KEY, 0)) != Some(msg_a as i64)
                || call(
                    Syscall::Shmctl.raw(),
                    a2(shm_a, IPC_STAT, shared_stat.as_mut_ptr() as u64),
                ) != Some(0)
                || u64::from_ne_bytes(shared_stat[48..56].try_into().unwrap()) != 4096
            {
                return Err("removing colliding fresh-namespace ids damaged shared namespace");
            }
            let _ = call(Syscall::Semctl.raw(), a3(sem_a, 0, IPC_RMID, 0));
            let _ = call(Syscall::Msgctl.raw(), a2(msg_a, IPC_RMID, 0));
            let _ = call(Syscall::Shmctl.raw(), a2(shm_a, IPC_RMID, 0));
            Ok(())
        })();
        crate::namespaces::__test_reset_all();
        set_task(FAKE_TASK);
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/sysvipc_namespace",
    smoke_abi_sysvipc_namespace_share_and_isolation
);

/// A namespace ends, and the semaphores and queues in it, when its last task unshares,
/// joins another one or exits. The tables of these objects are locked then, and a task's
/// namespace is looked up with them locked: the lock checker of the kernel tests fails this
/// one if a namespace ends with the lock of that lookup held.
#[cfg(feature = "container")]
fn smoke_abi_sysvipc_objects_end_with_their_namespace() -> TestResult {
    with_setup(|| {
        use crate::namespaces::{
            current_ipc_ns, release_task, setns_ipc, unshare_ipc, IpcNamespace,
        };
        /// How a task leaves its namespace, where it may go to another one.
        type Leave = fn(u64, &Arc<IpcNamespace>);
        let other = IpcNamespace::new();
        let ways: [(Leave, &'static str); 3] = [
            (
                |task, _| unshare_ipc(task),
                "a namespace outlasts the unshare of its only task",
            ),
            (
                |task, other| setns_ipc(task, other.clone()),
                "a namespace outlasts the setns of its only task",
            ),
            (
                |task, _| release_task(task),
                "a namespace outlasts the exit of its only task",
            ),
        ];
        for (leave, outlasts) in ways {
            unshare_ipc(FAKE_TASK);
            let namespace = current_ipc_ns(FAKE_TASK)
                .map(|ns| Arc::downgrade(&ns))
                .ok_or("no private namespace")?;
            let set = call(Syscall::Semget.raw(), a2(0, 1, IPC_CREAT | 0o600));
            let queue = call(Syscall::Msgget.raw(), a1(0, IPC_CREAT | 0o600));
            if !matches!((set, queue), (Some(0..), Some(0..))) {
                return Err("no semaphores or no queue in a new namespace");
            }
            leave(FAKE_TASK, &other);
            if namespace.upgrade().is_some() {
                return Err(outlasts);
            }
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/sysvipc_namespace",
    smoke_abi_sysvipc_objects_end_with_their_namespace
);

// ── Shmat ───────────────────────────────────────────────────────────
//
// shmat(shmid, shmaddr, shmflg). Entry validation precedes object lookup and
// the focused positive test installs a live address space.

fn smoke_abi_ipc_shmat_neg() -> TestResult {
    with_setup(|| {
        if call(Syscall::Shmat.raw(), a2(987654, 0, 0)) != Some(EINVAL) {
            return Err("shmat on a bad shmid must be EINVAL");
        }
        let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o700))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        if call(Syscall::Shmat.raw(), a2(id, 0, SHM_REMAP)) != Some(EINVAL) {
            return Err("SHM_REMAP with a NULL address was not EINVAL");
        }
        if call(Syscall::Shmat.raw(), a2(id, 0x4000_0001, 0)) != Some(EINVAL) {
            return Err("unaligned shmat without SHM_RND was not EINVAL");
        }
        if call(Syscall::Shmat.raw(), a2(id, 0x123, SHM_RND | SHM_REMAP)) != Some(EINVAL) {
            return Err("SHM_RND|SHM_REMAP accepted an address rounded to NULL");
        }
        // Linux ignores unknown shmat bits. With no fixture AS the call gets
        // as far as the mapping guard and stops there, which is the signal
        // that the flag was accepted rather than rejected.
        //
        // That guard used to answer `invalid_op()` and this case tested for
        // its absence from the value register (`is_some()` being false).
        // `invalid_op` leaves `value` at 0 though, and 0 is a legitimate
        // shmat return — an attachment at address 0 — so the guard now
        // answers -ENOMEM, the same thing this function already returns two
        // arms up when `place_mmap_va` comes back empty. Asserting
        // that specific value is strictly better than asserting a
        // non-answer: -EINVAL still means the flag was rejected, but so did
        // every other non-Ok status before.
        match call(Syscall::Shmat.raw(), a2(id, 0, 0x2)) {
            Some(v) if v == ENOMEM => {}
            Some(v) if v == EINVAL => {
                return Err("shmat rejected an otherwise ignored unknown flag bit")
            }
            _ => return Err("shmat with an unknown flag bit did not reach the mapping guard"),
        }
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmat_neg);

fn smoke_abi_ipc_shmat_address_modes_and_remap() -> TestResult {
    with_setup(|| {
        with_ipc_shm_as(|as_ref| {
            let id = call(Syscall::Shmget.raw(), a2(0, 8192, IPC_CREAT | 0o700))
                .filter(|id| *id > 0)
                .ok_or("setup: first shmget failed")? as u64;
            let rounded = AddressSpace::USER_FIXED_FLOOR + 0x20_0000;
            if call(Syscall::Shmat.raw(), a2(id, rounded + 0x123, SHM_RND)) != Some(rounded as i64)
            {
                return Err("SHM_RND did not round the fixed address down");
            }
            if call(Syscall::Shmat.raw(), a2(id, rounded, 0)) != Some(EINVAL) {
                return Err("fixed shmat silently replaced an overlap without SHM_REMAP");
            }

            let exec_base = rounded + 0x4000;
            if call(
                Syscall::Shmat.raw(),
                a2(id, exec_base, SHM_RDONLY | SHM_EXEC),
            ) != Some(exec_base as i64)
            {
                return Err("SHM_RDONLY|SHM_EXEC attach failed");
            }
            let exec_region = as_ref
                .regions_snapshot()
                .into_iter()
                .find(|region| region.base.as_u64() == exec_base)
                .ok_or("readonly executable attach has no VMA")?;
            if !exec_region.perms.contains(RegionPerms::READ)
                || !exec_region.perms.contains(RegionPerms::EXEC)
                || !exec_region.perms.contains(RegionPerms::SHARED)
                || !exec_region.perms.contains(RegionPerms::SYSV_SHM)
                || exec_region.perms.contains(RegionPerms::WRITE)
            {
                return Err("SHM_RDONLY|SHM_EXEC produced wrong region permissions");
            }
            if call(Syscall::MProtect.raw(), a2(exec_base + 4096, 4096, 1)) != Some(0) {
                return Err("mprotect could not split the tracked SysV attachment");
            }
            if as_ref
                .regions_snapshot()
                .into_iter()
                .filter(|region| {
                    region.base.as_u64() < exec_base + 8192
                        && region.base.as_u64() + region.len > exec_base
                })
                .any(|region| !region.perms.contains(RegionPerms::SYSV_SHM))
            {
                return Err("mprotect split lost SysV VMA provenance");
            }

            let id2 = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: second shmget failed")? as u64;
            if call(Syscall::Shmat.raw(), a2(id2, rounded, SHM_REMAP)) != Some(rounded as i64) {
                return Err("SHM_REMAP did not replace the fixed mapping");
            }
            let munmap_base = rounded + 0x8000;
            if call(Syscall::Shmat.raw(), a2(id2, munmap_base, 0)) != Some(munmap_base as i64)
                || call(Syscall::Munmap.raw(), a1(munmap_base, 4096)) != Some(0)
            {
                return Err("munmap did not remove a complete SysV attachment");
            }

            let mut stat1 = [0u8; 112];
            let mut stat2 = [0u8; 112];
            if call(
                Syscall::Shmctl.raw(),
                a2(id, IPC_STAT, stat1.as_mut_ptr() as u64),
            ) != Some(0)
                || call(
                    Syscall::Shmctl.raw(),
                    a2(id2, IPC_STAT, stat2.as_mut_ptr() as u64),
                ) != Some(0)
            {
                return Err("IPC_STAT after SHM_REMAP failed");
            }
            // Each mapping counts (`shm_open`, `shm_close`): what is left at `rounded`, and the
            // two that `mprotect` made at `exec_base`.
            if u64::from_ne_bytes(stat1[88..96].try_into().unwrap()) != 3
                || u64::from_ne_bytes(stat2[88..96].try_into().unwrap()) != 1
            {
                return Err("SHM_REMAP did not update shm_nattch exactly");
            }
            if call(Syscall::Shmdt.raw(), a0(rounded)) != Some(0)
                || call(Syscall::Shmdt.raw(), a0(rounded)) != Some(0)
                || call(Syscall::Shmdt.raw(), a0(exec_base)) != Some(0)
            {
                return Err("shmdt failed for a tracked attachment");
            }
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            let _ = call(Syscall::Shmctl.raw(), a2(id2, IPC_RMID, 0));
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shmat_address_modes_and_remap
);

/// `do_shmat` with an address is `do_mmap(MAP_FIXED)`: one below
/// `mmap_min_addr` is EPERM, with SHM_RND and SHM_REMAP too, and keeps no
/// attachment. The lowest allowed address works.
fn smoke_abi_ipc_shmat_below_mmap_min_addr() -> TestResult {
    const FLOOR: u64 = AddressSpace::USER_FIXED_FLOOR;
    with_setup(|| {
        with_ipc_shm_as(|as_ref| {
            let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            let attach = |base, flags| call(Syscall::Shmat.raw(), a2(id, base, flags));
            let before = as_ref.region_count();
            let refused = [
                attach(0x1000, 0),
                attach(0x1000, SHM_REMAP),
                attach(0x1800, SHM_RND),
                attach(FLOOR - 4096, SHM_RDONLY),
            ];
            let after = as_ref.region_count();
            let lowest = attach(FLOOR, 0);
            let mut stat = [0u8; 112];
            let stated = call(
                Syscall::Shmctl.raw(),
                a2(id, IPC_STAT, stat.as_mut_ptr() as u64),
            );
            let _ = call(Syscall::Shmdt.raw(), a0(FLOOR));
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            if refused != [Some(EPERM); 4] || after != before {
                return Err("shmat below mmap_min_addr was not EPERM");
            }
            if lowest != Some(FLOOR as i64) {
                return Err("shmat at mmap_min_addr failed");
            }
            if stated != Some(0) || u64::from_ne_bytes(stat[88..96].try_into().unwrap()) != 1 {
                return Err("a refused shmat stayed attached");
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi/shmat", smoke_abi_ipc_shmat_below_mmap_min_addr);

/// `do_shmat` maps a segment attached with SHM_RDONLY from a file that is open
/// for reading, so `mprotect` cannot make the attachment writable.
fn smoke_abi_ipc_shmat_rdonly_stays_read_only() -> TestResult {
    const PROT_READ: u64 = 1;
    const PROT_READ_WRITE: u64 = 3;
    with_setup(|| {
        with_ipc_shm_as(|_| {
            let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            let attach = |flags| {
                call(Syscall::Shmat.raw(), a2(id, 0, flags))
                    .filter(|base| *base > 0)
                    .ok_or("setup: shmat failed")
            };
            let protect =
                |base: i64, prot| call(Syscall::MProtect.raw(), a2(base as u64, 4096, prot));
            let read_only = attach(SHM_RDONLY)?;
            let writable = attach(0)?;
            let verdicts = (
                protect(read_only, PROT_READ_WRITE),
                protect(read_only, PROT_READ),
                protect(writable, PROT_READ),
                protect(writable, PROT_READ_WRITE),
            );
            for base in [read_only, writable] {
                let _ = call(Syscall::Shmdt.raw(), a0(base as u64));
            }
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            if verdicts != (Some(EACCES), Some(0), Some(0), Some(0)) {
                return Err("mprotect does not go by how a segment was attached");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shmat_rdonly_stays_read_only
);

/// Fault in the page of `space` at `va`.
fn touch(space: &AddressSpace, va: u64) -> Result<(), &'static str> {
    // SAFETY: the fixture's live address space.
    unsafe { space.demand_alloc_page(VirtAddr::new(va)) }.map_err(|_| "the fault failed")
}

/// `migrate_folio_add`: `mbind(MPOL_MF_MOVE)` takes the page of a segment that
/// has one mapping, and only `MPOL_MF_MOVE_ALL` one with more. The local policy
/// has no nodes, so that each page counts as misplaced, and the target is the
/// node it is on: nothing has to be free on another one.
fn smoke_abi_ipc_mbind_moves_segment_pages() -> TestResult {
    const MPOL_LOCAL: u64 = 4;
    const MPOL_MF_STRICT: u64 = 1;
    const MPOL_MF_MOVE: u64 = 2;
    const MPOL_MF_MOVE_ALL: u64 = 4;
    with_setup(|| {
        with_ipc_shm_as(|space| {
            let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            // Attached, and the page touched.
            let attach = || {
                let base = call(Syscall::Shmat.raw(), a2(id, 0, 0))
                    .filter(|base| *base > 0)
                    .ok_or("setup: shmat failed")?;
                touch(space, base as u64).map(|()| base)
            };
            let first = attach()? as u64;
            let local = |flags| {
                call(
                    Syscall::Mbind.raw(),
                    SyscallArgs {
                        arg0: first,
                        arg1: 4096,
                        arg2: MPOL_LOCAL,
                        arg3: 0,
                        arg4: 0,
                        arg5: MPOL_MF_STRICT | flags,
                    },
                )
            };
            let alone = local(MPOL_MF_MOVE);
            let second = attach()? as u64;
            let shared = [local(MPOL_MF_MOVE), local(MPOL_MF_MOVE_ALL)];
            for base in [first, second] {
                let _ = call(Syscall::Shmdt.raw(), a0(base));
            }
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            if alone != Some(0) {
                return Err("MPOL_MF_MOVE did not take a page with one mapping");
            }
            if shared != [Some(EIO), Some(0)] {
                return Err("a page with two mappings must need MPOL_MF_MOVE_ALL");
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi/shmat", smoke_abi_ipc_mbind_moves_segment_pages);

/// `shm_set_policy`: a segment keeps the policy that `mbind` gives a part of it, for all who
/// have it attached, and for that part alone.
fn smoke_abi_ipc_segment_keeps_its_policy() -> TestResult {
    const MPOL_DEFAULT: i32 = 0;
    const MPOL_LOCAL: i32 = 4;
    const MPOL_F_ADDR: u64 = 2;
    with_setup(|| {
        with_ipc_shm_as(|_| {
            let id = call(Syscall::Shmget.raw(), a2(0, 8192, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            let attach = || {
                call(Syscall::Shmat.raw(), a2(id, 0, 0))
                    .filter(|base| *base > 0)
                    .map(|base| base as u64)
                    .ok_or("setup: shmat failed")
            };
            let (first, second) = (attach()?, attach()?);
            let bind = |mode: i32| {
                call(
                    Syscall::Mbind.raw(),
                    SyscallArgs {
                        arg0: first + 4096,
                        arg1: 4096,
                        arg2: mode as u64,
                        ..SyscallArgs::default()
                    },
                )
            };
            let told = |va: u64| {
                let mut mode = -1i32;
                let done = call(
                    Syscall::GetMempolicy.raw(),
                    SyscallArgs {
                        arg0: &mut mode as *mut i32 as u64,
                        arg3: va,
                        arg4: MPOL_F_ADDR,
                        ..SyscallArgs::default()
                    },
                );
                (done, mode)
            };
            let bound = bind(MPOL_LOCAL);
            let of_two = [told(second), told(second + 4096)];
            let unbound = bind(MPOL_DEFAULT);
            let after = told(second + 4096);
            for base in [first, second] {
                let _ = call(Syscall::Shmdt.raw(), a0(base));
            }
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            if bound != Some(0) || unbound != Some(0) {
                return Err("mbind of a segment failed");
            }
            if of_two != [(Some(0), MPOL_DEFAULT), (Some(0), MPOL_LOCAL)] {
                return Err("another attachment does not have the segment's policy");
            }
            if after != (Some(0), MPOL_DEFAULT) {
                return Err("the segment kept a policy that was taken back");
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi/shmat", smoke_abi_ipc_segment_keeps_its_policy);

/// `folio_migrate_mapping` refuses a page with more references than the
/// mappings it is about to move: `move_pages` leaves a segment's page alone
/// while a mapping that it does not know has it. With every mapping at hand the
/// page moves, for all of them, with its contents and its references. A fork's
/// child that has not touched the page is not among them.
fn smoke_abi_ipc_shm_page_moves_only_with_every_mapping() -> TestResult {
    use narf_memory::AddressSpaceError;

    const STAMP: u64 = 0x73_6861_7265_6421;
    with_setup(|| {
        with_ipc_shm_as(|parent| {
            let vtable = crate::handlers::shmem_vtable().ok_or("setup: no shmem registry")?;
            let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            let base = call(Syscall::Shmat.raw(), a2(id, 0, 0))
                .filter(|base| *base > 0)
                .ok_or("setup: shmat failed")? as u64;
            let backing = |space: &AddressSpace| {
                space
                    .lookup(VirtAddr::new(base))
                    .and_then(|region| region.phys.first().map(|phys| phys.raw()))
            };
            let verdict = (|| -> Result<(), &'static str> {
                touch(parent, base)?;
                let old = backing(parent).ok_or("the attachment has no page")?;
                // SAFETY: the segment's own page, which nothing else uses.
                unsafe {
                    PhysAddr::new(old)
                        .kernel_mut_ptr::<u64>()
                        .write_volatile(STAMP)
                };
                let move_page = |spaces: &[Arc<AddressSpace>]| -> Result<u64, AddressSpaceError> {
                    let new = narf_memory::alloc_frame()
                        .map_err(|_| AddressSpaceError::AllocationFailed)?;
                    let phys = new.start_address().raw();
                    narf_memory::with_shared_mapping_transaction(|| {
                        crate::handlers::move_registry_frame(vtable, spaces, old, new)
                    })
                    .map(|()| phys)
                };

                // SAFETY: the parent has a live root; the test owns the child.
                let child = unsafe { parent.clone_for_fork() }.map_err(|_| "fork failed")?;
                let child = Arc::new(child);
                if (vtable.frame_refs)(old) != 1 || backing(&child) != Some(0) {
                    return Err("a fork gave the child a page that it did not touch");
                }
                touch(&child, base)?;
                if (vtable.frame_refs)(old) != 2 {
                    return Err("the child's fault did not take a reference to the page");
                }
                if move_page(&[Arc::clone(parent)]) != Err(AddressSpaceError::Pinned) {
                    return Err("a page moved away from under a mapping");
                }
                if backing(parent) != Some(old)
                    || backing(&child) != Some(old)
                    || (vtable.frame_refs)(old) != 2
                {
                    return Err("a refused move changed something");
                }

                let new = move_page(&[Arc::clone(parent), Arc::clone(&child)])
                    .map_err(|_| "a page did not move with all its mappings")?;
                if backing(parent) != Some(new) || backing(&child) != Some(new) {
                    return Err("a mapping stayed behind");
                }
                if (vtable.frame_refs)(new) != 2 || (vtable.owns_frame)(old) {
                    return Err("the references did not move with the page");
                }
                // SAFETY: the registry keeps the new page for the mappings.
                let seen = unsafe { PhysAddr::new(new).kernel_ptr::<u64>().read_volatile() };
                if seen != STAMP {
                    return Err("the contents did not move with the page");
                }
                drop(child);
                if (vtable.frame_refs)(new) != 1 {
                    return Err("the child's exit did not drop its reference");
                }
                Ok(())
            })();
            let _ = call(Syscall::Shmdt.raw(), a0(base));
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            verdict
        })
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shm_page_moves_only_with_every_mapping
);

/// `dup_mmap` -> `shm_open`: a fork's child has the attachments of its parent from when it has
/// the mappings. So the segment stays for it, contents and all, when a thread of the parent
/// detaches and removes it before the child has touched a page, and goes with the child.
fn smoke_abi_ipc_shm_child_keeps_a_detached_segment() -> TestResult {
    const STAMP: u8 = 0x6B;
    with_setup(|| {
        with_ipc_shm_as(|parent| {
            let vtable = crate::handlers::shmem_vtable().ok_or("setup: no shmem registry")?;
            let id = call(Syscall::Shmget.raw(), a2(0, 2 * 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            let base = call(Syscall::Shmat.raw(), a2(id, 0, 0))
                .filter(|base| *base > 0)
                .map(|base| base as u64);
            let backing = |space: &AddressSpace| {
                let base = base.map(VirtAddr::new)?;
                let (_, phys) = space.page_backing(base)?;
                (phys.raw() != 0).then_some(phys)
            };
            let forked = (|| {
                touch(parent, base.ok_or("setup: shmat failed")?)?;
                let phys = backing(parent).ok_or("the attachment has no page")?;
                // SAFETY: the segment's own page, which nothing else uses.
                unsafe { phys.kernel_mut_ptr::<u8>().write_volatile(STAMP) };
                // SAFETY: the parent has a live root; the test owns the child.
                let child = unsafe { parent.clone_for_fork() }.map_err(|_| "fork failed")?;
                Ok::<_, &'static str>((child, phys))
            })();
            let detached = call(Syscall::Shmdt.raw(), a0(base.unwrap_or(0)));
            let removed = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            let (child, phys) = forked?;
            if detached != Some(0) || removed != Some(0) {
                return Err("the parent could not let go of the segment");
            }
            touch(&child, base.unwrap_or(0))?;
            // SAFETY: the child's mapping has the page.
            let seen = unsafe { phys.kernel_ptr::<u8>().read_volatile() };
            if backing(&child) != Some(phys) || seen != STAMP {
                return Err("the child has another page than the parent had");
            }
            drop(child);
            if (vtable.owns_frame)(phys.raw()) {
                return Err("the segment outlived its last attachment");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shm_child_keeps_a_detached_segment
);

/// A segment has no page until one is touched (`shm_fault`). Then every attachment gets that
/// one, and `mincore` tells of it before it does.
fn smoke_abi_ipc_shm_pages_come_at_first_touch() -> TestResult {
    with_setup(|| {
        with_ipc_shm_as(|space| {
            let id = call(Syscall::Shmget.raw(), a2(0, 2 * 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            let attach = || {
                call(Syscall::Shmat.raw(), a2(id, 0, 0))
                    .filter(|base| *base > 0)
                    .map(|base| base as u64)
                    .ok_or("setup: shmat failed")
            };
            let backing = |base: u64| {
                let region = space.lookup(VirtAddr::new(base))?;
                let phys = region.phys.first().map(|phys| phys.raw())?;
                (phys != 0).then_some(phys)
            };
            let resident = |base: u64| {
                let mut pages = [0xFFu8; 2];
                let asked = call(
                    Syscall::Mincore.raw(),
                    a2(base, 2 * 4096, pages.as_mut_ptr() as u64),
                );
                (asked == Some(0)).then_some(pages)
            };
            let (first, second) = (attach()?, attach()?);
            let verdict = (|| -> Result<(), &'static str> {
                if backing(first).is_some() || resident(first) != Some([0, 0]) {
                    return Err("a segment has pages that nobody has touched");
                }
                touch(space, first)?;
                if backing(second).is_some() || resident(second) != Some([1, 0]) {
                    return Err("mincore does not tell of the segment's page");
                }
                touch(space, second)?;
                if backing(first).is_none() || backing(first) != backing(second) {
                    return Err("two attachments have different pages");
                }
                Ok(())
            })();
            for base in [first, second] {
                let _ = call(Syscall::Shmdt.raw(), a0(base));
            }
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            verdict
        })
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shm_pages_come_at_first_touch
);

/// `newseg`: nothing but `kernel.shmmax` bounds a segment. A page past the first gigabyte is
/// one page, for who maps that part, and with `SHM_NORESERVE` the size of the segment counts
/// nowhere before that.
fn smoke_abi_ipc_long_segment_takes_what_is_touched() -> TestResult {
    const LEN: u64 = 1 << 40;
    with_setup(|| {
        let flags = IPC_CREAT | SHM_NORESERVE | 0o600;
        let id = call(Syscall::Shmget.raw(), a2(0, LEN, flags))
            .filter(|id| *id > 0)
            .ok_or("a segment of a terabyte was refused")? as u64;
        let verdict = (|| -> Result<(), &'static str> {
            let vtable = crate::handlers::shmem_vtable().ok_or("setup: no shmem registry")?;
            let handle = crate::handlers::__test_shm_handle(id).ok_or("setup: no segment")?;
            let usage = || (vtable.usage)(handle, 0, u64::MAX);
            if (vtable.len_of)(handle) != LEN || usage() != (0, 0) {
                return Err("the segment is not as long as asked, or has pages");
            }
            let phys = (vtable.fault)(handle, LEN - 4096).map_err(|_| "no last page")?;
            let known = (vtable.owns_frame)(phys) && usage() == (1, 0);
            narf_memory::shmem::release_mapping(phys);
            if !known || (vtable.fault)(handle, LEN).is_ok() {
                return Err("the last page is not the only one");
            }
            Ok(())
        })();
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        verdict
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_long_segment_takes_what_is_touched
);

/// `get_futex_key` of a word in a segment: the segment and the offset in it. It is
/// one futex through every attachment, and it stays the same one when the page
/// moves.
fn smoke_abi_ipc_shm_futex_goes_by_segment_and_offset() -> TestResult {
    use crate::handlers::get_futex_key;

    with_setup(|| {
        with_ipc_shm_as(|space| {
            let vtable = crate::handlers::shmem_vtable().ok_or("setup: no shmem registry")?;
            let id = call(Syscall::Shmget.raw(), a2(0, 2 * 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            let attach = || {
                call(Syscall::Shmat.raw(), a2(id, 0, 0))
                    .filter(|base| *base > 0)
                    .map(|base| base as u64)
            };
            let first = attach().ok_or("setup: shmat failed")?;
            let mut second = None;
            let verdict = (|| -> Result<(), &'static str> {
                let key = |addr| get_futex_key(false, addr).map_err(|_| "no futex key");
                let word = key(first + 0x1008)?;
                if key(first + 8)? == word || key(first + 0x100c)? == word {
                    return Err("two words of a segment are one futex");
                }
                touch(space, first + 4096)?;
                let old = space
                    .lookup(VirtAddr::new(first))
                    .and_then(|region| region.phys.get(1).map(|phys| phys.raw()))
                    .ok_or("the attachment has no second page")?;
                let new = narf_memory::alloc_frame().map_err(|_| "setup: no frame")?;
                narf_memory::with_shared_mapping_transaction(|| {
                    let spaces = [Arc::clone(space)];
                    crate::handlers::move_registry_frame(vtable, &spaces, old, new)
                })
                .map_err(|_| "the segment's page did not move")?;
                if key(first + 0x1008)? != word {
                    return Err("a futex is another one after its page moved");
                }
                let base = *second.insert(attach().ok_or("the second shmat failed")?);
                if key(base + 0x1008)? != word || key(base + 8)? == word {
                    return Err("two attachments of a segment do not share its futexes");
                }
                Ok(())
            })();
            for base in [Some(first), second].into_iter().flatten() {
                let _ = call(Syscall::Shmdt.raw(), a0(base));
            }
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            verdict
        })
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shm_futex_goes_by_segment_and_offset
);

/// `CLONE_CHILD_CLEARTID` on a word in a segment: the exit of a child with its
/// own memory wakes the futex that the parent waits on.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ipc_shm_clear_child_tid_is_the_parents_futex() -> TestResult {
    use crate::handlers::{__test_take_clear_child_tid_key, futex_shared_key_in, pid_to_task_raw};
    const CLONE_CHILD_CLEARTID: u64 = 0x0020_0000;
    const SIGCHLD: u64 = 17;

    with_setup(|| {
        with_ipc_shm_as(|space| {
            narf_scheduler::__reset_queues_for_test();
            let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            let base = call(Syscall::Shmat.raw(), a2(id, 0, 0))
                .filter(|base| *base > 0)
                .ok_or("setup: shmat failed")? as u64;
            // struct clone_args: flags, pidfd, child_tid, parent_tid, exit_signal.
            let mut args = [0u64; 11];
            args[0] = CLONE_CHILD_CLEARTID;
            args[2] = base + 0x108;
            args[4] = SIGCHLD;
            let size = core::mem::size_of_val(&args) as u64;
            let cloned = call(Syscall::Clone3.raw(), a1(args.as_ptr() as u64, size));
            let waited_on = futex_shared_key_in(space, base + 0x108, false).ok();
            let mut woken = None;
            if let Some(pid) = cloned.filter(|pid| *pid > 0) {
                // The child never ran: end it here.
                let pid = pid as u64;
                let child = pid_to_task_raw(pid).unwrap_or(pid);
                woken = __test_take_clear_child_tid_key(child);
                crate::handlers::shm_process_exit(pid, child);
                #[cfg(feature = "container")]
                crate::namespaces::release_task(child);
                let _ = crate::task::release_task(child);
                narf_scheduler::__reset_queues_for_test();
            }
            let _ = call(Syscall::Shmdt.raw(), a0(base));
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            if woken.is_none() || woken != waited_on {
                return Err("the child's exit does not wake the parent's futex");
            }
            Ok(())
        })
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shm_clear_child_tid_is_the_parents_futex
);

fn smoke_abi_ipc_mremap_fixed_detaches_destination_shm() -> TestResult {
    with_setup(|| {
        with_ipc_shm_as(|as_ref| {
            const TARGET: u64 = AddressSpace::USER_FIXED_FLOOR + 0x60_0000;
            const SOURCE: u64 = TARGET + 0x20_0000;
            const MREMAP_MAYMOVE_FIXED: u64 = 3;
            let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            if call(Syscall::Shmat.raw(), a2(id, TARGET, 0)) != Some(TARGET as i64) {
                return Err("setup: fixed shmat destination failed");
            }
            if as_ref
                .map_region(Region {
                    base: VirtAddr::new(SOURCE),
                    len: 4096,
                    perms: RegionPerms::READ | RegionPerms::WRITE,
                    phys: alloc::vec![PhysAddr::new(0)].into(),
                })
                .is_err()
            {
                return Err("setup: private mremap source failed");
            }
            let moved = call(
                Syscall::Mremap.raw(),
                SyscallArgs {
                    arg0: SOURCE,
                    arg1: 4096,
                    arg2: 4096,
                    arg3: MREMAP_MAYMOVE_FIXED,
                    arg4: TARGET,
                    ..Default::default()
                },
            );
            if moved != Some(TARGET as i64) {
                return Err("MREMAP_FIXED did not replace the SysV destination");
            }
            let mut stat = [0u8; 112];
            if call(
                Syscall::Shmctl.raw(),
                a2(id, IPC_STAT, stat.as_mut_ptr() as u64),
            ) != Some(0)
                || u64::from_ne_bytes(stat[88..96].try_into().unwrap()) != 0
            {
                return Err("MREMAP_FIXED destination punch did not decrement shm_nattch");
            }
            if call(Syscall::Shmdt.raw(), a0(TARGET)) != Some(EINVAL) {
                return Err("displaced SysV destination left a stale shmdt attachment");
            }
            let _ = call(Syscall::Munmap.raw(), a1(TARGET, 4096));
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_mremap_fixed_detaches_destination_shm
);

// ── Shmdt ───────────────────────────────────────────────────────────
//
// shmdt(shmaddr) requires a page-aligned original attachment address.

fn smoke_abi_ipc_shmdt_neg() -> TestResult {
    with_setup(|| {
        if call(Syscall::Shmdt.raw(), a0(0x4000_0001)) != Some(EINVAL)
            || call(Syscall::Shmdt.raw(), a0(0x4000_0000)) != Some(EINVAL)
        {
            Err("shmdt invalid/misaligned address was not EINVAL")
        } else {
            Ok(())
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmdt_neg);

fn smoke_abi_ipc_shm_rmid_defers_until_shmdt() -> TestResult {
    with_setup(|| {
        with_ipc_shm_as(|as_ref| {
            let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            let base = call(Syscall::Shmat.raw(), a2(id, 0, 0))
                .filter(|base| *base > 0)
                .ok_or("automatic shmat failed")? as u64;
            if call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0)) != Some(0) {
                return Err("IPC_RMID of attached segment failed");
            }
            let mut stat = [0u8; 112];
            if call(
                Syscall::Shmctl.raw(),
                a2(id, IPC_STAT, stat.as_mut_ptr() as u64),
            ) != Some(EINVAL)
            {
                return Err("IPC_RMID did not remove the public shmid immediately");
            }
            if as_ref.region_len_at_base(narf_memory::VirtAddr::new(base)) != Some(4096) {
                return Err("IPC_RMID destroyed a still-attached mapping");
            }
            if call(Syscall::Shmdt.raw(), a0(base)) != Some(0)
                || call(Syscall::Shmdt.raw(), a0(base)) != Some(EINVAL)
            {
                return Err("final shmdt lifecycle/duplicate result was wrong");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shm_rmid_defers_until_shmdt
);

fn smoke_abi_ipc_shm_process_exit_updates_nattch() -> TestResult {
    with_setup(|| {
        with_ipc_shm_as(|_| {
            let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            if call(Syscall::Shmat.raw(), a2(id, 0, 0)).is_none() {
                return Err("setup: shmat failed");
            }
            let pid = u64::from(crate::handlers::current_ucred().pid);
            crate::handlers::shm_process_exit(pid, crate::handlers::current_task_id());

            let mut stat = [0u8; 112];
            if call(
                Syscall::Shmctl.raw(),
                a2(id, IPC_STAT, stat.as_mut_ptr() as u64),
            ) != Some(0)
                || u64::from_ne_bytes(stat[88..96].try_into().unwrap()) != 0
            {
                return Err("process exit did not close the inherited SysV attachment");
            }
            if call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0)) != Some(0) {
                return Err("IPC_RMID after implicit exit detach failed");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shm_process_exit_updates_nattch
);

/// Linux `exit_mmap` closes the SysV mappings of an mm that dies without its
/// owner exiting. NARF used to key this state by the page-table root, so the
/// next address space to reuse a freed root inherited the dead one's owner
/// set and its last process exit left `shm_nattch` raised.
fn smoke_abi_ipc_shm_address_space_teardown_closes_attachments() -> TestResult {
    with_setup(|| {
        let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        with_ipc_shm_as(|_| {
            if call(Syscall::Shmat.raw(), a2(id, 0, 0)).is_none() {
                return Err("setup: shmat failed");
            }
            Ok(())
        })?;
        let mut stat = [0u8; 112];
        if call(
            Syscall::Shmctl.raw(),
            a2(id, IPC_STAT, stat.as_mut_ptr() as u64),
        ) != Some(0)
            || u64::from_ne_bytes(stat[88..96].try_into().unwrap()) != 0
        {
            return Err("a torn-down address space kept its SysV attachment");
        }
        // A fresh address space starts with no owners: its own exit closes
        // its attachment even right after the previous one was freed.
        with_ipc_shm_as(|_| {
            if call(Syscall::Shmat.raw(), a2(id, 0, 0)).is_none() {
                return Err("setup: second shmat failed");
            }
            let pid = u64::from(crate::handlers::current_ucred().pid);
            crate::handlers::shm_process_exit(pid, crate::handlers::current_task_id());
            let mut stat = [0u8; 112];
            if call(
                Syscall::Shmctl.raw(),
                a2(id, IPC_STAT, stat.as_mut_ptr() as u64),
            ) != Some(0)
                || u64::from_ne_bytes(stat[88..96].try_into().unwrap()) != 0
            {
                return Err("a new address space inherited a freed one's owners");
            }
            Ok(())
        })?;
        if call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0)) != Some(0) {
            return Err("IPC_RMID after teardown failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shm_address_space_teardown_closes_attachments
);

/// `dup_mmap` -> `shm_open`: the child of a plain `fork` has its parent's
/// attachments, and they are counted: they stay when the parent detaches, and
/// go with the child's exit. One under `MADV_DONTFORK` stays with the parent.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_ipc_shm_fork_child_inherits_attachments() -> TestResult {
    const MADV_DONTFORK: u64 = 10;
    with_setup(|| {
        with_ipc_shm_as(|_| {
            narf_scheduler::__reset_queues_for_test();
            let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
                .filter(|id| *id > 0)
                .ok_or("setup: shmget failed")? as u64;
            // shmid64_ds::shm_nattch
            let attached = || {
                let mut stat = [0u8; 112];
                call(
                    Syscall::Shmctl.raw(),
                    a2(id, IPC_STAT, stat.as_mut_ptr() as u64),
                )
                .filter(|ret| *ret == 0)
                .map(|_| u64::from_ne_bytes(stat[88..96].try_into().unwrap()))
            };
            let attach = || {
                call(Syscall::Shmat.raw(), a2(id, 0, 0))
                    .filter(|base| *base > 0)
                    .map(|base| base as u64)
            };
            let base = attach().ok_or("setup: shmat failed")?;
            let own = attach().ok_or("setup: the second shmat failed")?;
            let marked = call(Syscall::Madvise.raw(), a2(own, 4096, MADV_DONTFORK));
            let forked_pid = call(Syscall::Fork.raw(), a0(0)).filter(|pid| *pid > 0);
            let forked = attached();
            let _ = call(Syscall::Shmdt.raw(), a0(own));
            let detached = call(Syscall::Shmdt.raw(), a0(base));
            let Some(pid) = forked_pid else {
                let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
                return Err("fork failed");
            };
            let pid = pid as u64;
            let kept = attached();

            // The child never ran: end it here, attachments first as in its exit.
            let child = crate::handlers::pid_to_task_raw(pid).unwrap_or(pid);
            crate::handlers::shm_process_exit(pid, child);
            let left = attached();
            #[cfg(feature = "container")]
            crate::namespaces::release_task(child);
            let _ = crate::task::release_task(child);
            narf_scheduler::__reset_queues_for_test();
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));

            if marked != Some(0) {
                return Err("setup: madvise failed");
            }
            if forked != Some(3) {
                return Err("fork did not count exactly the child's attachment");
            }
            if detached != Some(0) || kept != Some(1) {
                return Err("the child's attachment went with its parent's");
            }
            if left != Some(0) {
                return Err("the child's attachment did not go with its exit");
            }
            Ok(())
        })
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shm_fork_child_inherits_attachments
);

// ── Shmctl ──────────────────────────────────────────────────────────
//
// shmctl(shmid, cmd, buf). IPC_RMID on an unknown id → -EINVAL; IPC_STAT
// with buf=0 on an unknown id → -EINVAL. A real positive path needs a
// segment, which requires the vtable-backed shmget — covered separately.

fn smoke_abi_ipc_shmctl_pos() -> TestResult {
    with_setup(|| {
        // Create a real segment, then IPC_STAT fills one complete shmid64_ds.
        let id = match call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT)) {
            Some(id) if id > 0 => id as u64,
            _ => return Err("setup: shmget create failed (shmem vtable absent?)"),
        };
        let mut stat = [0u8; 112];
        if call(
            Syscall::Shmctl.raw(),
            a2(id, IPC_STAT, stat.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("shmctl IPC_STAT on a live segment should return 0");
        }
        // Clean up: IPC_RMID → 0.
        match call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0)) {
            Some(0) => Ok(()),
            _ => Err("shmctl IPC_RMID on a live segment should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmctl_pos);

fn smoke_abi_ipc_shmctl_neg() -> TestResult {
    with_setup(|| {
        // IPC_RMID on a non-existent id → EINVAL (no vtable dependency).
        match call(Syscall::Shmctl.raw(), a2(987654, IPC_RMID, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("shmctl IPC_RMID on a bad shmid must be EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmctl_neg);

fn smoke_abi_ipc_shmctl_exact_order_permissions_and_set() -> TestResult {
    with_setup(|| {
        if call(Syscall::Shmctl.raw(), a2(987654, IPC_SET, BAD_PTR)) != Some(EFAULT) {
            return Err("IPC_SET did not import shmid_ds before id lookup");
        }
        if call(Syscall::Shmctl.raw(), a2(987654, 0x7f, BAD_PTR)) != Some(EINVAL)
            || call(
                Syscall::Shmctl.raw(),
                a2(987654, IPC_STAT | IPC_64, BAD_PTR),
            ) != Some(EINVAL)
        {
            return Err("native shmctl did not reject unknown/IPC_64-tagged commands first");
        }

        let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        if call(Syscall::Shmctl.raw(), a2(id, IPC_STAT, BAD_PTR)) != Some(EFAULT) {
            return Err("IPC_STAT bad output pointer was not EFAULT");
        }
        let mut set = [0u8; 112];
        set[4..8].copy_from_slice(&2000u32.to_ne_bytes());
        set[8..12].copy_from_slice(&3000u32.to_ne_bytes());
        set[20..24].copy_from_slice(&0o640u32.to_ne_bytes());
        if call(Syscall::Shmctl.raw(), a2(id, IPC_SET, set.as_ptr() as u64)) != Some(0) {
            return Err("owner IPC_SET failed");
        }
        let mut stat = [0u8; 112];
        if call(
            Syscall::Shmctl.raw(),
            a2(id, IPC_STAT, stat.as_mut_ptr() as u64),
        ) != Some(0)
            || u32::from_ne_bytes(stat[4..8].try_into().unwrap()) != 2000
            || u32::from_ne_bytes(stat[8..12].try_into().unwrap()) != 3000
            || u32::from_ne_bytes(stat[20..24].try_into().unwrap()) != 0o640
        {
            return Err("IPC_SET fields did not round-trip through IPC_STAT");
        }

        // Move only the EFFECTIVE uid, keeping the saved uid at 0 as the
        // way back. `setresuid(1000, 1000, 1000)` moves all three and is
        // IRREVERSIBLE — Linux clears the capability sets on a root ->
        // non-root transition (cap_emulate_setxuid), so the restore
        // afterwards would need a CAP_SETUID the task no longer holds.
        // Dropping euid alone clears only the EFFECTIVE set, and returning
        // euid to 0 restores it from permitted, which is exactly how a
        // set-uid helper brackets a privileged section.
        if call(
            Syscall::Setresuid.raw(),
            a2(u32::MAX as u64, 1000, u32::MAX as u64),
        ) != Some(0)
        {
            return Err("failed to install non-owner test credentials");
        }
        let non_owner_set = call(Syscall::Shmctl.raw(), a2(id, IPC_SET, set.as_ptr() as u64));
        let non_owner_rmid = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        let _ = call(
            Syscall::Setresuid.raw(),
            a2(u32::MAX as u64, 0, u32::MAX as u64),
        );
        if non_owner_set != Some(EPERM) || non_owner_rmid != Some(EPERM) {
            return Err("non-owner shmctl mutation was not EPERM");
        }
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shmctl_exact_order_permissions_and_set
);

fn smoke_abi_ipc_shmctl_info_stat_and_lock() -> TestResult {
    with_setup(|| {
        // Above `SHMMAX`, and longer than a file can be.
        for size in [u64::MAX, 1 << 63] {
            if call(Syscall::Shmget.raw(), a2(0, size, IPC_CREAT)) != Some(EINVAL) {
                return Err("shmget above configured SHMMAX must return EINVAL");
            }
        }
        let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;

        let mut limits = [0u8; 72];
        let ipc_info = call_raw(
            Syscall::Shmctl.raw(),
            a2(id, IPC_INFO, limits.as_mut_ptr() as u64),
        );
        let read_u64 = |bytes: &[u8], offset: usize| {
            u64::from_ne_bytes(bytes[offset..offset + 8].try_into().unwrap())
        };
        if ipc_info.value < id
            || read_u64(&limits, 0) != crate::sysvipc::SHMMAX
            || read_u64(&limits, 8) != 1
            || read_u64(&limits, 16) != 4096
            || read_u64(&limits, 24) != 4096
            || read_u64(&limits, 32) != crate::sysvipc::SHMALL
        {
            return Err("shmctl IPC_INFO did not expose configured shared-memory limits");
        }
        let mut usage = [0u8; 48];
        let shm_info = call_raw(
            Syscall::Shmctl.raw(),
            a2(id, SHM_INFO, usage.as_mut_ptr() as u64),
        );
        if shm_info.value < id
            || u32::from_ne_bytes(usage[..4].try_into().unwrap()) < 1
            || read_u64(&usage, 8) < 1
            || read_u64(&usage, 16) + read_u64(&usage, 24) >= read_u64(&usage, 8)
        {
            // Nobody has touched the page of the segment.
            return Err("shmctl SHM_INFO did not report namespace usage");
        }

        let mut stat = [0u8; 112];
        if call(
            Syscall::Shmctl.raw(),
            a2(id, SHM_STAT, stat.as_mut_ptr() as u64),
        ) != Some(id as i64)
        {
            return Err("shmctl SHM_STAT did not return the indexed segment's full id");
        }
        if call(Syscall::Shmctl.raw(), a2(987_654, SHM_STAT, BAD_PTR)) != Some(EINVAL)
            || call(Syscall::Shmctl.raw(), a2(id, SHM_STAT, BAD_PTR)) != Some(EFAULT)
            || call(
                Syscall::Shmctl.raw(),
                a2(u64::from(u32::MAX), IPC_INFO, BAD_PTR),
            ) != Some(EINVAL)
        {
            return Err("extended shmctl lookup/copyout errno ordering diverged from Linux");
        }

        // One page in memory, which SHM_UNLOCK is to look at.
        let vtable = crate::handlers::shmem_vtable().ok_or("setup: no shmem registry")?;
        let handle = crate::handlers::__test_shm_handle(id).ok_or("setup: no segment")?;
        let phys = (vtable.fault)(handle, 0).map_err(|_| "setup: no page")?;
        narf_memory::shmem::release_mapping(phys);
        if call(Syscall::Shmctl.raw(), a2(id, SHM_LOCK, 0)) != Some(0) {
            return Err("owner shmctl SHM_LOCK failed");
        }
        stat.fill(0);
        if call(
            Syscall::Shmctl.raw(),
            a2(id, IPC_STAT, stat.as_mut_ptr() as u64),
        ) != Some(0)
            || u32::from_ne_bytes(stat[20..24].try_into().unwrap()) & SHM_LOCKED == 0
        {
            return Err("SHM_LOCK did not publish Linux's SHM_LOCKED mode bit");
        }
        let looked_at =
            || narf_memory::vmstat::events(narf_memory::vmstat::VmEvent::UnevictablePgscanned);
        let before = looked_at();
        if call(Syscall::Shmctl.raw(), a2(id, SHM_UNLOCK, 0)) != Some(0) {
            return Err("owner shmctl SHM_UNLOCK failed");
        }
        if looked_at() == before {
            return Err("SHM_UNLOCK does not count the pages in unevictable_pgs_scanned");
        }

        if call(
            Syscall::Setresuid.raw(),
            a2(u32::MAX as u64, 1000, u32::MAX as u64),
        ) != Some(0)
        {
            return Err("failed to install non-owner test credentials");
        }
        let denied_stat = call(
            Syscall::Shmctl.raw(),
            a2(id, SHM_STAT, stat.as_mut_ptr() as u64),
        );
        let any_stat = call(
            Syscall::Shmctl.raw(),
            a2(id, SHM_STAT_ANY, stat.as_mut_ptr() as u64),
        );
        let denied_lock = call(Syscall::Shmctl.raw(), a2(id, SHM_LOCK, 0));
        let _ = call(
            Syscall::Setresuid.raw(),
            a2(u32::MAX as u64, 0, u32::MAX as u64),
        );
        if denied_stat != Some(EACCES) || any_stat != Some(id as i64) || denied_lock != Some(EPERM)
        {
            return Err("extended shmctl permission behavior diverged from Linux");
        }

        let mut owner = [0u8; 112];
        owner[4..8].copy_from_slice(&1000u32.to_ne_bytes());
        owner[8..12].copy_from_slice(&1000u32.to_ne_bytes());
        owner[20..24].copy_from_slice(&0o600u32.to_ne_bytes());
        if call(
            Syscall::Shmctl.raw(),
            a2(id, IPC_SET, owner.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setup: could not assign SHM_LOCK test owner");
        }
        let task = crate::handlers::current_task_id();
        // Model an unprivileged owner: Linux gates SHM_LOCK on
        // `ns_capable(CAP_IPC_LOCK)` and only then on RLIMIT_MEMLOCK, so a
        // non-cap owner over a zero limit gets EPERM. `drop_ipc_privilege`
        // takes the ids and that capability together; the full drop below
        // keeps this case's "no privilege at all" shape explicit.
        // setup() restores full caps for the next test.
        drop_ipc_privilege(task, 1000);
        crate::handlers::__test_set_caps(task, 0, 0);
        let mut limit = [0u8; 16];
        limit[8..].copy_from_slice(&(8u64 * 1024 * 1024).to_ne_bytes());
        if call(Syscall::Setrlimit.raw(), a1(8, limit.as_ptr() as u64)) != Some(0)
            || call(Syscall::Shmctl.raw(), a2(id, SHM_LOCK, 0)) != Some(EPERM)
        {
            return Err("zero RLIMIT_MEMLOCK must make owner SHM_LOCK return EPERM");
        }
        limit[..8].copy_from_slice(&4096u64.to_ne_bytes());
        if call(Syscall::Setrlimit.raw(), a1(8, limit.as_ptr() as u64)) != Some(0)
            || call(Syscall::Shmctl.raw(), a2(id, SHM_LOCK, 0)) != Some(0)
        {
            return Err("owner SHM_LOCK within RLIMIT_MEMLOCK failed");
        }
        let second = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
            .filter(|second| *second > 0)
            .ok_or("setup: second SHM_LOCK segment failed")? as u64;
        if call(Syscall::Shmctl.raw(), a2(second, SHM_LOCK, 0)) != Some(ENOMEM) {
            return Err("aggregate SHM_LOCK charge above RLIMIT_MEMLOCK must be ENOMEM");
        }
        if call(Syscall::Shmctl.raw(), a2(id, SHM_UNLOCK, 0)) != Some(0)
            || call(Syscall::Shmctl.raw(), a2(second, SHM_LOCK, 0)) != Some(0)
            || call(Syscall::Shmctl.raw(), a2(second, IPC_RMID, 0)) != Some(0)
        {
            return Err("SHM_UNLOCK did not release the per-user lock charge");
        }
        restore_ipc_privilege(task);
        if call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0)) != Some(0) {
            return Err("extended shmctl test cleanup failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_shmctl_info_stat_and_lock
);

fn smoke_abi_ipc_shmat_permission_denied_before_as() -> TestResult {
    with_setup(|| {
        let id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o400))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        let _ = call(
            Syscall::Setresuid.raw(),
            a2(u32::MAX as u64, 1000, u32::MAX as u64),
        );
        let readonly = call(Syscall::Shmat.raw(), a2(id, 0, SHM_RDONLY));
        let writable = call(Syscall::Shmat.raw(), a2(id, 0, 0));
        let _ = call(
            Syscall::Setresuid.raw(),
            a2(u32::MAX as u64, 0, u32::MAX as u64),
        );
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        if readonly != Some(EACCES) || writable != Some(EACCES) {
            Err("shmat did not enforce read/write IPC permissions before mapping")
        } else {
            Ok(())
        }
    })
}
kernel_test_in!(
    "syscall_abi/shmat",
    smoke_abi_ipc_shmat_permission_denied_before_as
);

// shmctl's three refusals are not interchangeable, and which one wins is
// decided by different kernel helpers:
//   * ipc/util.c::ipcctl_obtain_check  -> -EINVAL (no such id) then -EPERM
//     (not uid/cuid, no CAP_SYS_ADMIN) for IPC_SET / IPC_RMID;
//   * ipc/shm.c::shmctl_do_lock        -> the same ladder for SHM_LOCK /
//     SHM_UNLOCK, gated on CAP_IPC_LOCK;
//   * ipc/util.c::ipcperms             -> -EACCES, reached only by the
//     read-only IPC_STAT / SHM_STAT family.
// So a world-readable, world-writable segment still refuses a foreign
// IPC_RMID with -EPERM: the mutating commands never look at the mode bits.
// An ipcrm-style reaper depends on exactly this — -EINVAL means "already
// gone, keep going", -EPERM means "someone else's, report it".
fn smoke_abi_ipc_shmctl_eperm_vs_eacces_vs_einval() -> TestResult {
    with_setup(|| {
        // Mode 0o666: every permission bit granted to every class.
        let open_id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o666))
            .filter(|id| *id > 0)
            .ok_or("setup: world-accessible shmget failed")? as u64;
        // Mode 0o600: readable by the owner only.
        let closed_id = call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: owner-only shmget failed")? as u64;

        let mut stat = [0u8; 112];
        let mut set = [0u8; 112];
        set[20..24].copy_from_slice(&0o666u32.to_ne_bytes());

        if call(
            Syscall::Setresuid.raw(),
            a2(u32::MAX as u64, 1000, u32::MAX as u64),
        ) != Some(0)
        {
            return Err("failed to install non-owner test credentials");
        }
        // ipcperms grants the read, so IPC_STAT succeeds ...
        let open_stat = call(
            Syscall::Shmctl.raw(),
            a2(open_id, IPC_STAT, stat.as_mut_ptr() as u64),
        );
        // ... while every mutating command still answers EPERM, because
        // ipcctl_obtain_check / shmctl_do_lock consult ownership only.
        let open_set = call(
            Syscall::Shmctl.raw(),
            a2(open_id, IPC_SET, set.as_ptr() as u64),
        );
        let open_rmid = call(Syscall::Shmctl.raw(), a2(open_id, IPC_RMID, 0));
        let open_lock = call(Syscall::Shmctl.raw(), a2(open_id, SHM_LOCK, 0));
        let open_unlock = call(Syscall::Shmctl.raw(), a2(open_id, SHM_UNLOCK, 0));
        // The owner-only segment is where EACCES lives.
        let closed_stat = call(
            Syscall::Shmctl.raw(),
            a2(closed_id, IPC_STAT, stat.as_mut_ptr() as u64),
        );
        let closed_rmid = call(Syscall::Shmctl.raw(), a2(closed_id, IPC_RMID, 0));
        // ksys_shmctl screens the ints before it dispatches, so a negative
        // shmid outranks an unknown command, and an unknown command outranks
        // the lookup. IPC_64 is not stripped by the native entry point.
        let neg_id = call(Syscall::Shmctl.raw(), a2(u64::from(u32::MAX), 0x7f, 0));
        let unknown_cmd = call(Syscall::Shmctl.raw(), a2(open_id, 0x7f, 0));
        let _ = call(
            Syscall::Setresuid.raw(),
            a2(u32::MAX as u64, 0, u32::MAX as u64),
        );

        if open_stat != Some(0) {
            return Err("mode 0o666 IPC_STAT was refused although ipcperms grants read");
        }
        if open_set != Some(EPERM)
            || open_rmid != Some(EPERM)
            || open_lock != Some(EPERM)
            || open_unlock != Some(EPERM)
        {
            return Err("mode 0o666 mutation by a non-owner was not EPERM");
        }
        if closed_stat != Some(EACCES) {
            return Err("mode 0o600 IPC_STAT by a non-owner was not EACCES");
        }
        if closed_rmid != Some(EPERM) {
            return Err("IPC_RMID by a non-owner reported the mode bits, not ownership");
        }
        if neg_id != Some(EINVAL) || unknown_cmd != Some(EINVAL) {
            return Err("shmctl argument/command screening did not precede the lookup");
        }

        // Back as the owner: the first IPC_RMID succeeds, and the second one
        // is EINVAL — ipc_rmid unpublishes the id, so a repeat reap looks
        // like "never existed", not EIDRM and not EPERM.
        if call(Syscall::Shmctl.raw(), a2(open_id, IPC_RMID, 0)) != Some(0)
            || call(Syscall::Shmctl.raw(), a2(closed_id, IPC_RMID, 0)) != Some(0)
        {
            return Err("owner IPC_RMID failed");
        }
        if call(Syscall::Shmctl.raw(), a2(open_id, IPC_RMID, 0)) != Some(EINVAL)
            || call(
                Syscall::Shmctl.raw(),
                a2(open_id, IPC_STAT, stat.as_mut_ptr() as u64),
            ) != Some(EINVAL)
            || call(Syscall::Shmctl.raw(), a2(open_id, SHM_LOCK, 0)) != Some(EINVAL)
        {
            return Err("a reaped shmid must be EINVAL for every shmctl command");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/sysvipc_correctness",
    smoke_abi_ipc_shmctl_eperm_vs_eacces_vs_einval
);

// #33: shmctl(IPC_STAT) fills shm_cpid (creator) at offset 80, translated into
// the reader's namespace, instead of leaving it caller-zeroed. shm_lpid stays
// 0 until the first shmat (unreachable here — no live AS).
fn smoke_abi_ipc_shmctl_cpid() -> TestResult {
    with_setup(|| {
        const C_TASK: u64 = 0x7500_0000;
        const C_PID: u64 = 0x00AB_CDEF; // fits shm_cpid's 4 bytes

        crate::task::release_task(C_TASK);
        let _ = crate::task::Task::new_registered(C_TASK, C_PID);
        crate::handlers::register_task_to_pid(C_TASK, C_PID);
        crate::handlers::register_pid_task_mapping(C_PID, C_TASK);

        let result = (|| {
            set_task(C_TASK);
            let id = match call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT)) {
                Some(id) if id > 0 => id as u64,
                _ => return Err("setup: shmget create failed (shmem vtable absent?)"),
            };
            let mut buf = [0u8; 112];
            if call(
                Syscall::Shmctl.raw(),
                a3(id, IPC_STAT, buf.as_mut_ptr() as u64, 0),
            ) != Some(0)
            {
                return Err("shmctl IPC_STAT into a buffer should return 0");
            }
            let segsz = u64::from_le_bytes(buf[48..56].try_into().unwrap());
            let cpid = u32::from_le_bytes(buf[80..84].try_into().unwrap());
            let lpid = u32::from_le_bytes(buf[84..88].try_into().unwrap());
            let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
            if segsz != 4096 {
                Err("shmctl IPC_STAT shm_segsz (offset 48) wrong")
            } else if cpid as u64 != C_PID {
                Err("shmctl IPC_STAT shm_cpid (offset 80) was not the creator's pid — left caller-zeroed (#33 bug)")
            } else if lpid != 0 {
                Err("shm_lpid should be 0 before any shmat")
            } else {
                Ok(())
            }
        })();
        set_task(FAKE_TASK);
        crate::task::release_task(C_TASK);
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmctl_cpid);

// ════════════════════════════════════════════════════════════════════
// NARF-native shmem registry (ShmemCreate / ShmemMap / ShmemDestroy)
// ════════════════════════════════════════════════════════════════════

// ── ShmemCreate ─────────────────────────────────────────────────────
//
// ShmemCreate(len): arg0 = length. Returns an opaque handle (ok) or
// invalid_op() when the registry rejects it (len=0 → BadLen → handle 0).

fn smoke_abi_ipc_shmem_create_pos() -> TestResult {
    with_setup(|| {
        // A 4 KiB segment → positive handle. Destroy it to clean up.
        match call(Syscall::ShmemCreate.raw(), a0(4096)) {
            Some(h) if h > 0 => {
                let _ = call(Syscall::ShmemDestroy.raw(), a0(h as u64));
                Ok(())
            }
            Some(_) => Err("shmem_create returned a non-positive handle"),
            None => Err("shmem_create returned invalid_op (shmem vtable absent)"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmem_create_pos);

fn smoke_abi_ipc_shmem_create_neg() -> TestResult {
    with_setup(|| {
        // len = 0 → registry BadLen → handle 0 → invalid_op (None).
        // (Also the path taken when the vtable is absent — either way None.)
        match call(Syscall::ShmemCreate.raw(), a0(0)) {
            None => Ok(()),
            Some(_) => Err("shmem_create(0) should be invalid_op (None)"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmem_create_neg);

// ── ShmemMap ────────────────────────────────────────────────────────
//
// ShmemMap(handle): maps the owning segment's frames into the AS. The
// harness has no address space, AND a foreign/unknown handle fails the
// pid-ownership check first — both lead to invalid_op(). Only the
// negative path is reachable.

fn smoke_abi_ipc_shmem_map_neg() -> TestResult {
    with_setup(|| {
        // Unknown handle → pid_of(handle)=0 != FAKE_TASK → invalid_op.
        // Not a Linux syscall at all — `shmem_map` is NARF-native, so its
        // ABI is the status word and failure is a non-Ok status, not an
        // errno. Nothing here to compare against Linux.
        match call(Syscall::ShmemMap.raw(), a0(987654)) {
            None => Ok(()),
            Some(_) => Err("shmem_map of a foreign/unknown handle should be invalid_op (None)"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmem_map_neg);

// ── ShmemDestroy ────────────────────────────────────────────────────
//
// ShmemDestroy(handle): the owner destroys its segment (ok(0)); a foreign
// or unknown handle fails the pid check → invalid_op().

fn smoke_abi_ipc_shmem_destroy_pos() -> TestResult {
    with_setup(|| {
        // Create as FAKE_TASK, then destroy as the same task → ok(0).
        let h = match call(Syscall::ShmemCreate.raw(), a0(4096)) {
            Some(h) if h > 0 => h as u64,
            _ => return Err("setup: shmem_create failed (shmem vtable absent?)"),
        };
        match call(Syscall::ShmemDestroy.raw(), a0(h)) {
            Some(0) => Ok(()),
            _ => Err("shmem_destroy of an owned handle should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmem_destroy_pos);

fn smoke_abi_ipc_shmem_destroy_neg() -> TestResult {
    with_setup(|| {
        // Unknown handle → pid mismatch → invalid_op (None).
        match call(Syscall::ShmemDestroy.raw(), a0(987654)) {
            None => Ok(()),
            Some(_) => Err("shmem_destroy of an unknown handle should be invalid_op (None)"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmem_destroy_neg);

/// A region belongs to the process: one that a thread creates has the id that
/// process-exit observers get, and the other threads can map and destroy it.
fn smoke_abi_ipc_shmem_region_is_the_process_s() -> TestResult {
    const THREAD: u64 = 0xD032;
    with_setup(|| {
        with_ipc_shm_as(|space| {
            crate::task::release_task(THREAD);
            let _thread = crate::task::Task::new_registered(THREAD, THREAD);
            crate::handlers::register_task_to_pid(THREAD, FAKE_TASK);
            set_task(THREAD);
            let handle = call(Syscall::ShmemCreate.raw(), a0(8192));
            set_task(FAKE_TASK);
            crate::task::release_task(THREAD);
            let handle = handle
                .filter(|handle| *handle > 0)
                .ok_or("setup: shmem_create failed")? as u64;
            let vtable = crate::handlers::shmem_vtable().ok_or("setup: no shmem registry")?;
            if (vtable.pid_of)(handle) != FAKE_TASK {
                let _ = (vtable.destroy)(handle);
                return Err("a thread's region is not the process's");
            }
            let base = call(Syscall::ShmemMap.raw(), a0(handle));
            let destroyed = call(Syscall::ShmemDestroy.raw(), a0(handle));
            let Some(base) = base.filter(|base| *base > 0) else {
                return Err("another thread could not map the process's region");
            };
            if destroyed != Some(0) {
                return Err("another thread could not destroy the process's region");
            }
            let page = space
                .lookup(VirtAddr::new(base as u64))
                .and_then(|region| region.phys.first().map(|phys| phys.raw()))
                .ok_or("the mapping has no page")?;
            if (vtable.frame_refs)(page) != 1 {
                return Err("the mapping does not keep the destroyed region's page");
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmem_region_is_the_process_s);

/// The regions of an unprivileged user together stay within RLIMIT_MEMLOCK, and
/// one that is destroyed no longer counts.
fn smoke_abi_ipc_shmem_counts_against_memlock() -> TestResult {
    const RLIMIT_MEMLOCK: u64 = 8;
    with_setup(|| {
        // A user that nothing else locks memory for.
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        crate::handlers::__test_set_fsids(FAKE_TASK, 54_321, 54_321);
        let mut limit = [0u8; 16];
        limit[..8].copy_from_slice(&8192u64.to_ne_bytes());
        limit[8..].copy_from_slice(&8192u64.to_ne_bytes());
        if call(
            Syscall::Setrlimit.raw(),
            a1(RLIMIT_MEMLOCK, limit.as_ptr() as u64),
        ) != Some(0)
        {
            return Err("setup: setrlimit failed");
        }
        let create = |len| call(Syscall::ShmemCreate.raw(), a0(len)).map(|handle| handle as u64);
        let destroy = |handle| call(Syscall::ShmemDestroy.raw(), a0(handle)) == Some(0);
        let first = create(8192).ok_or("a region within RLIMIT_MEMLOCK was refused")?;
        if let Some(second) = create(4096) {
            destroy(second);
            destroy(first);
            return Err("the regions of one user went past RLIMIT_MEMLOCK");
        }
        if !destroy(first) {
            return Err("shmem_destroy failed");
        }
        let third = create(4096).ok_or("a destroyed region still counts")?;
        if !destroy(third) {
            return Err("shmem_destroy failed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shmem_counts_against_memlock);

// ── SysV shm with no shmem backend ─────────────────────────────────────
//
// Each of `shmget`, `shmat` and `shmctl(IPC_INFO)` has an arm for "this
// kernel has no shmem vtable installed". All three used to take it with
// `SyscallReturn::invalid_op()`, whose `value` — the register the Linux ABI
// returns — is 0. So `shmget` reported segment id 0 as though it had
// allocated one, `shmat` reported an attachment at address 0, and IPC_INFO
// reported a filled-in `struct shminfo` over a buffer nothing wrote.
//
// The arms are unreachable in a booted kernel, where the vtable is installed
// at init — which is exactly why they went unnoticed. `__test_swap_shmem_
// vtable` makes them reachable from a test and nowhere else.

/// With the backend removed, all three report -ENOSYS.
///
/// ENOSYS rather than ENOMEM: the resource is not scarce, the subsystem is
/// absent, and a caller that reads ENOSYS falls back to a file-backed or
/// anonymous shared mapping instead of retrying.
fn smoke_abi_ipc_shm_without_backend_is_enosys() -> TestResult {
    with_setup(|| {
        // Create a real segment first — `shmat` resolves the segment before
        // it consults the vtable, so without one it would stop at EINVAL and
        // never reach the arm under test.
        let shmid = match call(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT)) {
            Some(id) if id > 0 => id as u64,
            _ => return Err("shmget create should succeed while the backend is installed"),
        };

        let saved = crate::handlers::__test_swap_shmem_vtable(None);
        if saved.is_none() {
            // Nothing to remove: the harness booted without the backend, so
            // the arms under test are already the only ones reachable and
            // the case cannot distinguish the fix from the bug.
            return Err("no shmem vtable was installed, so this case proves nothing");
        }
        let get = call_raw(Syscall::Shmget.raw(), a2(0, 4096, IPC_CREAT)).value as i64;
        let at = call_raw(Syscall::Shmat.raw(), a2(shmid, 0, 0)).value as i64;
        let mut info = [0u64; 8];
        let ctl = call_raw(
            Syscall::Shmctl.raw(),
            a2(shmid, IPC_INFO, info.as_mut_ptr() as u64),
        )
        .value as i64;
        crate::handlers::__test_swap_shmem_vtable(saved);

        // Each failure is named separately: 0 from `shmget` is a segment id,
        // 0 from `shmat` is an attach address, and either one is handed
        // straight into the caller's next operation.
        if get == 0 {
            return Err("shmget with no backend reported segment id 0");
        }
        if at == 0 {
            return Err("shmat with no backend reported an attachment at address 0");
        }
        if ctl == 0 {
            return Err("shmctl(IPC_INFO) with no backend reported a filled-in shminfo");
        }
        if get != ENOSYS || at != ENOSYS || ctl != ENOSYS {
            return Err("SysV shm with no backend must report -ENOSYS");
        }
        if info != [0u64; 8] {
            return Err("shmctl(IPC_INFO) wrote to the caller's buffer after failing");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_ipc_shm_without_backend_is_enosys);
