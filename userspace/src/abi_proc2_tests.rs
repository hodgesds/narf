// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — proc group, audit pass 2.
//!
//! Additional process/thread-management coverage that drives handler
//! branches the first `abi_proc_tests.rs` file does not: the NULL-pointer
//! and round-trip arms of `prctl` (PR_SET/GET_NAME, PR_SET/GET_DUMPABLE),
//! the `arch_prctl` EFAULT + alternate-subcode arms, `capget`'s datap-NULL
//! version probe, `capset`'s datap-NULL / wrong-pid arms, the `kcmp`
//! distinct-task ordering arm, `pidfd_send_signal`'s real queue path, the
//! `waitid` P_PID + non-WNOHANG fallback arms, `getppid` with a real
//! injected parent, `getpgid` of a non-self pid, and the `unshare`
//! mount-namespace arm. Shares the harness in [`crate::abi_test_support`];
//! every test drives `kernel_syscall_entry` against a synthetic `AbiCtx`.

use core::sync::atomic::{AtomicBool, Ordering};

use crate::abi_test_support::*;

// ── getppid(2) — real (injected) parent is reported ──

fn smoke_abi_proc2_getppid_injected_parent() -> TestResult {
    with_setup(|| {
        // The base file only asserts getppid >= 0. Inject a real parent-of
        // mapping (keyed by the caller's VISIBLE pid, which setup() pins to
        // FAKE_TASK via register_task_to_pid) and assert getppid reads it
        // back exactly — exercising the non-default (`unwrap_or(0)` miss)
        // branch of sys_getppid.
        crate::handlers::__test_inject_parent_of(FAKE_TASK, 7);
        match call(Syscall::GetPpid.raw(), a0(0)) {
            Some(7) => Ok(()),
            _ => Err("getppid did not report the injected parent pid"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_getppid_injected_parent);

// ── getpgid(2) — non-self target (pid != 0 translation arm) ──

fn smoke_abi_proc2_getpgid_other_pid() -> TestResult {
    with_setup(|| {
        // Linux first resolves a non-zero pid with find_task_by_vpid. Register
        // a real target so the success arm is distinct from missing-PID ESRCH.
        const OTHER: u64 = 200;
        let owner = crate::task::Task::new_registered(OTHER, OTHER);
        crate::handlers::register_pid_task_mapping(OTHER, OTHER);
        let existing = call(Syscall::Getpgid.raw(), a0(OTHER));
        crate::task::release_task(OTHER);
        drop(owner);
        if existing != Some(OTHER as i64) {
            return Err("getpgid(other) did not return the registered task's pgid");
        }

        // kernel/sys.c::do_getpgid initializes retval=-ESRCH before
        // find_task_by_vpid. An arbitrary absent pid and a negative pid_t both
        // miss that lookup; neither may manufacture a default pgid.
        if call(Syscall::Getpgid.raw(), a0(123_456)) != Some(ESRCH) {
            return Err("getpgid of a nonexistent PID did not return -ESRCH");
        }
        if call(Syscall::Getpgid.raw(), a0((-1i64) as u64)) != Some(ESRCH) {
            return Err("getpgid of a negative pid_t did not return -ESRCH");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_getpgid_other_pid);

fn smoke_abi_prctl_speculation_controls() -> TestResult {
    use crate::speculation::{
        PR_GET_SPECULATION_CTRL as GET, PR_SET_SPECULATION_CTRL as SET, PR_SPEC_DISABLE,
        PR_SPEC_ENABLE, PR_SPEC_NOT_AFFECTED, PR_SPEC_PRCTL, PR_SPEC_STORE_BYPASS,
    };
    with_setup(|| {
        // kernel/sys.c rejects nonzero unused arguments before it consults
        // the architecture: arg3..arg5 for GET, arg4..arg5 for SET.
        for args in [
            a2(GET, 0, 1),
            a3(GET, 0, 0, 1),
            a4(GET, 0, 0, 0, 1),
            a3(SET, 0, 4, 1),
            a4(SET, 0, 4, 0, 1),
            a2(GET, u64::MAX, 1),
            a3(SET, u64::MAX, 4, 1),
        ] {
            if call(Syscall::Prctl.raw(), args) != Some(EINVAL) {
                return Err("nonzero reserved speculation argument must return EINVAL");
            }
        }
        // A speculation control the architecture does not have is ENODEV.
        for selector in [3, 64, u64::MAX] {
            if call(Syscall::Prctl.raw(), a1(GET, selector)) != Some(ENODEV)
                || call(Syscall::Prctl.raw(), a2(SET, selector, PR_SPEC_DISABLE)) != Some(ENODEV)
            {
                return Err("an unknown speculation control must return ENODEV");
            }
        }
        // PR_SPEC_STORE_BYPASS exists on both architectures, and its answer
        // is a state mask, never an error.
        let ssb = call(Syscall::Prctl.raw(), a1(GET, PR_SPEC_STORE_BYPASS));
        let known = [
            PR_SPEC_NOT_AFFECTED,
            PR_SPEC_ENABLE,
            PR_SPEC_DISABLE,
            PR_SPEC_PRCTL | PR_SPEC_ENABLE,
        ];
        if !ssb.is_some_and(|state| known.contains(&(state as u64))) {
            return Err("PR_SPEC_STORE_BYPASS must report a speculation state");
        }
        #[cfg(target_arch = "x86_64")]
        {
            use crate::speculation::{
                PR_SPEC_FORCE_DISABLE, PR_SPEC_INDIRECT_BRANCH, PR_SPEC_L1D_FLUSH,
            };
            use narf_arch::x86_64::spec_ctrl::{ssb_status, SsbMode};
            // The answer is the booted mode's (Linux `ssb_prctl_get`).
            let booted = ssb_status();
            let want = match booted.mode {
                SsbMode::None if booted.bug => PR_SPEC_ENABLE,
                SsbMode::None => PR_SPEC_NOT_AFFECTED,
                SsbMode::Disable => PR_SPEC_DISABLE,
                SsbMode::Prctl | SsbMode::Seccomp => PR_SPEC_PRCTL | PR_SPEC_ENABLE,
            };
            if ssb != Some(want as i64) {
                return Err("PR_SPEC_STORE_BYPASS does not report the booted mode");
            }
            // NARF runs no IBPB between tasks and STIBP always on where the
            // CPU has it; neither is a task's to change (`ib_prctl_get`).
            let ib = call(Syscall::Prctl.raw(), a1(GET, PR_SPEC_INDIRECT_BRANCH));
            let refused = match ib.map(|state| state as u64) {
                Some(PR_SPEC_DISABLE) => PR_SPEC_ENABLE,
                Some(PR_SPEC_ENABLE) => PR_SPEC_DISABLE,
                Some(PR_SPEC_NOT_AFFECTED) => PR_SPEC_ENABLE,
                _ => return Err("PR_SPEC_INDIRECT_BRANCH must report a fixed state"),
            };
            if ib != Some(PR_SPEC_NOT_AFFECTED as i64)
                && call(
                    Syscall::Prctl.raw(),
                    a2(SET, PR_SPEC_INDIRECT_BRANCH, refused),
                ) != Some(EPERM)
            {
                return Err("a task changed indirect-branch speculation it does not control");
            }
            if call(Syscall::Prctl.raw(), a2(SET, PR_SPEC_INDIRECT_BRANCH, 0)) != Some(ERANGE) {
                return Err("an unknown indirect-branch control must return ERANGE");
            }
            // No opt-in L1D flush (`l1d_flush_prctl_get` / `_set`).
            if call(Syscall::Prctl.raw(), a1(GET, PR_SPEC_L1D_FLUSH))
                != Some(PR_SPEC_FORCE_DISABLE as i64)
                || call(
                    Syscall::Prctl.raw(),
                    a2(SET, PR_SPEC_L1D_FLUSH, PR_SPEC_ENABLE),
                ) != Some(EPERM)
            {
                return Err("PR_SPEC_L1D_FLUSH must be reported force-disabled");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/speculation",
    smoke_abi_prctl_speculation_controls
);

// ── prctl(2) — PR_SET/GET_NAME round-trip + NULL-pointer arms ──

fn smoke_abi_proc2_prctl_name_roundtrip() -> TestResult {
    with_setup(|| {
        // PR_SET_NAME = 15 with a (kernel-stack) "user" buffer copies up to
        // TASK_COMM_LEN bytes and trims at NUL; PR_GET_NAME = 16 copies the
        // stored 16-byte name back. copy_{from,to}_user operate on real
        // addresses in the harness, so this exercises the NAME arms that the
        // base file (NO_NEW_PRIVS only) never touches.
        const PR_SET_NAME: u64 = 15;
        const PR_GET_NAME: u64 = 16;
        let mut name = [0u8; 16];
        name[..4].copy_from_slice(b"abi\0");
        match call(
            Syscall::Prctl.raw(),
            a1(PR_SET_NAME, name.as_mut_ptr() as u64),
        ) {
            Some(0) => {}
            _ => return Err("PR_SET_NAME did not return 0"),
        }
        let mut out = [0u8; 16];
        match call(
            Syscall::Prctl.raw(),
            a1(PR_GET_NAME, out.as_mut_ptr() as u64),
        ) {
            Some(0) => {}
            _ => return Err("PR_GET_NAME did not return 0"),
        }
        if &out[..3] == b"abi" && out[3] == 0 {
            Ok(())
        } else {
            Err("PR_GET_NAME did not read back the name set by PR_SET_NAME")
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_prctl_name_roundtrip);

fn smoke_abi_proc2_prctl_set_name_null() -> TestResult {
    with_setup(|| {
        // PR_SET_NAME with a NULL arg pointer is a failed
        // `strncpy_from_user`, which `kernel/sys.c` reports as -EFAULT:
        //
        //     if (strncpy_from_user(comm, (char __user *)arg2,
        //                           sizeof(me->comm) - 1) < 0)
        //             return -EFAULT;
        //
        // This used to return the bare -1 sentinel = EPERM, telling a
        // caller its process was forbidden to rename itself rather than
        // that it had passed a bad buffer.
        const PR_SET_NAME: u64 = 15;
        match call(Syscall::Prctl.raw(), a1(PR_SET_NAME, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("PR_SET_NAME(NULL) did not return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_prctl_set_name_null);

fn smoke_abi_proc2_prctl_get_name_null() -> TestResult {
    with_setup(|| {
        // PR_GET_NAME with a NULL out pointer is a failed
        // `copy_to_user`, which `kernel/sys.c` reports as -EFAULT:
        //
        //     if (copy_to_user((char __user *)arg2, comm, sizeof(comm)))
        //             return -EFAULT;
        const PR_GET_NAME: u64 = 16;
        match call(Syscall::Prctl.raw(), a1(PR_GET_NAME, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("PR_GET_NAME(NULL) did not return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_prctl_get_name_null);

fn smoke_abi_proc2_prctl_dumpable_roundtrip() -> TestResult {
    with_setup(|| {
        // PR_SET_DUMPABLE = 4 (arg=1) then PR_GET_DUMPABLE = 3 must read back
        // 1 — a distinct round-trip pair from the NO_NEW_PRIVS one the base
        // file covers, and neither arm takes a user pointer.
        const PR_SET_DUMPABLE: u64 = 4;
        const PR_GET_DUMPABLE: u64 = 3;
        match call(Syscall::Prctl.raw(), a1(PR_SET_DUMPABLE, 1)) {
            Some(0) => {}
            _ => return Err("PR_SET_DUMPABLE did not return 0"),
        }
        match call(Syscall::Prctl.raw(), a0(PR_GET_DUMPABLE)) {
            Some(1) => Ok(()),
            _ => Err("PR_GET_DUMPABLE did not read back 1"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_prctl_dumpable_roundtrip);

// ── arch_prctl(2) — EFAULT + alternate-subcode arms ──

#[cfg(target_arch = "x86_64")]
fn smoke_abi_proc2_arch_prctl_get_fs_efault() -> TestResult {
    with_setup(|| {
        // ARCH_GET_FS = 0x1003 with a NULL destination: the RDMSR succeeds
        // but copy_to_user(0, ..) fails, taking the EFAULT arm. The base
        // file only exercises the success (valid-buffer) GET_FS path.
        const ARCH_GET_FS: u64 = 0x1003;
        match call(Syscall::ArchPrctl.raw(), a1(ARCH_GET_FS, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("arch_prctl ARCH_GET_FS(NULL) did not return -EFAULT"),
        }
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_proc2_arch_prctl_get_fs_efault);

#[cfg(target_arch = "x86_64")]
fn smoke_abi_proc2_arch_prctl_get_gs_efault() -> TestResult {
    with_setup(|| {
        // ARCH_GET_GS = 0x1004 with a NULL destination is `put_user`'s
        // -EFAULT (do_arch_prctl_64). This used to pin -EINVAL, the answer of
        // NARF's unimplemented GS arm, not Linux's.
        const ARCH_GET_GS: u64 = 0x1004;
        match call(Syscall::ArchPrctl.raw(), a1(ARCH_GET_GS, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("arch_prctl ARCH_GET_GS(NULL) did not return -EFAULT"),
        }
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_proc2_arch_prctl_get_gs_efault);

#[cfg(target_arch = "x86_64")]
fn smoke_abi_proc2_arch_prctl_unknown_einval() -> TestResult {
    with_setup(|| {
        // An unrecognised sub-code (0x9999) falls to the `_ => EINVAL` arm —
        // the catch-all the base file's comment mentions but never tests.
        match call(Syscall::ArchPrctl.raw(), a1(0x9999, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("arch_prctl with an unknown subcode did not return -EINVAL"),
        }
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_proc2_arch_prctl_unknown_einval);

// ── capget(2) — datap == NULL version probe ──

fn smoke_abi_proc2_capget_probe() -> TestResult {
    with_setup(|| {
        // A valid v3 header with datap == NULL is the version-probe form:
        // capget returns 0 without writing any cap data. The base file's
        // capget cases cover the round-trip and the hdrp==NULL EFAULT, not
        // this datap==NULL success arm.
        const CAP_VERSION_3: u32 = 0x2008_0522;
        let mut hdr = [0u8; 8];
        hdr[..4].copy_from_slice(&CAP_VERSION_3.to_le_bytes());
        match call(Syscall::Capget.raw(), a1(hdr.as_mut_ptr() as u64, 0)) {
            Some(0) => Ok(()),
            _ => Err("capget(hdr, NULL) version probe did not return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_capget_probe);

// ── capset(2) — datap == NULL EFAULT + visible-self / wrong-pid arms ──

fn smoke_abi_proc2_capset_null_data() -> TestResult {
    with_setup(|| {
        // capset rejects a NULL datap up-front via the `hdrp == 0 || datap
        // == 0 → EFAULT` arm, before any version parsing. The base file's
        // capset_neg exercises the bad-version EINVAL arm instead.
        let mut hdr = [0u8; 8];
        const CAP_VERSION_3: u32 = 0x2008_0522;
        hdr[..4].copy_from_slice(&CAP_VERSION_3.to_le_bytes());
        match call(Syscall::Capset.raw(), a1(hdr.as_mut_ptr() as u64, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("capset(hdr, NULL) did not return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_capset_null_data);

/// Linux accepts the caller's visible PID in `cap_user_header_t.pid`, not
/// only its internal scheduler task ID.  `dbus-broker-launch` follows the
/// standard capget→capset sequence with `getpid_cached()` here while it drops
/// privileges before exec; rejecting that PID made the launcher exit 1 before
/// the broker could serve the system bus.
fn smoke_abi_proc2_capset_visible_self_pid() -> TestResult {
    with_setup(|| {
        const TASK: u64 = 0xBEEF;
        const PID: u64 = 0xCAFE;
        const CAP_VERSION_3: u32 = 0x2008_0522;

        set_task(TASK);
        crate::handlers::register_pid_task_mapping(PID, TASK);

        let mut hdr = [0u8; 8];
        hdr[..4].copy_from_slice(&CAP_VERSION_3.to_le_bytes());
        hdr[4..].copy_from_slice(&(PID as i32).to_le_bytes());
        let mut data = [0u8; 24];

        let result = call(
            Syscall::Capset.raw(),
            a1(hdr.as_mut_ptr() as u64, data.as_mut_ptr() as u64),
        );
        set_task(FAKE_TASK);

        match result {
            Some(0) => Ok(()),
            _ => Err("capset rejected the caller's visible self PID"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_capset_visible_self_pid);

fn smoke_abi_proc2_capset_other_pid() -> TestResult {
    with_setup(|| {
        // capset only operates on the calling thread; a header naming a pid
        // that is neither 0 nor the caller's visible PID takes the
        // `pid != self → -EPERM` arm. The base file never sets a non-self
        // pid.
        const CAP_VERSION_3: u32 = 0x2008_0522;
        let mut hdr = [0u8; 8];
        hdr[..4].copy_from_slice(&CAP_VERSION_3.to_le_bytes());
        // header pid field (offset 4) = some other pid (123456).
        hdr[4..].copy_from_slice(&123456i32.to_le_bytes());
        let mut data = [0u8; 24];
        match call(
            Syscall::Capset.raw(),
            a1(hdr.as_mut_ptr() as u64, data.as_mut_ptr() as u64),
        ) {
            Some(EPERM) => Ok(()),
            _ => Err("capset for a non-self pid did not return -EPERM"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_capset_other_pid);

// ── kcmp(2) — distinct-task ordering arm (returns 1 or 2) ──

fn smoke_abi_proc2_kcmp_distinct_order() -> TestResult {
    with_setup(|| {
        // Register a second resolvable pid, then kcmp(self, other, KCMP_FILE,
        // ..) with two *distinct* tasks. KCMP_FILE == 0 (a non-VM type) so the
        // handler returns the pointer-ordering 1 or 2 — the distinct-task arm
        // the base file (which only checks the equal-self → 0 path) misses.
        const KCMP_FILE: u64 = 0;
        // A real (registered, live) second process at a synthetic id that
        // cannot alias a boot task: kcmp's find_task_by_vpid needs a task.
        const OTHER: u64 = 0xC9C9;
        crate::task::release_task(OTHER);
        let _ = crate::task::Task::new_registered(OTHER, OTHER);
        crate::handlers::register_pid_task_mapping(OTHER, OTHER);
        let r = match call(Syscall::Kcmp.raw(), a3(FAKE_TASK, OTHER, KCMP_FILE, 0)) {
            Some(1) | Some(2) => Ok(()),
            _ => Err("kcmp on distinct tasks did not return an ordering (1/2)"),
        };
        crate::task::release_task(OTHER);
        r
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_kcmp_distinct_order);

// ── pidfd_send_signal(2) — real queue path (non-probe signum) ──

fn smoke_abi_proc2_pidfd_send_signal_queue() -> TestResult {
    with_setup(|| {
        // Mint a pidfd for self, then deliver a real signal (SIGKILL == 9).
        // Unlike the base file's sig-0 probe, this falls past the probe
        // short-circuit, queues the bit into SIGNAL_PENDING (boot-inited by
        // setup) and returns 0 — the actual delivery arm.
        let pidfd = match call(Syscall::PidfdOpen.raw(), a1(FAKE_TASK, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("pidfd_open setup failed"),
        };
        match call(Syscall::PidfdSendSignal.raw(), a3(pidfd, 9, 0, 0)) {
            Some(0) => Ok(()),
            _ => Err("pidfd_send_signal(SIGKILL) did not return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_pidfd_send_signal_queue);

// ── waitid(2) — P_PID + non-WNOHANG fallback arms ──

fn smoke_abi_proc2_waitid_ppid_no_child() -> TestResult {
    with_setup(|| {
        // waitid(P_PID, <pid>, infop, WNOHANG) with no matching child takes
        // the P_PID translation arm (want_pid = id, not -1) and then the
        // no-eligible-child gate → -ECHILD. The base file only drives P_ALL.
        // Linux: kernel/exit.c __do_wait leaves notask_error at -ECHILD when
        // the requested pid has no task; WNOHANG does not turn that into 0.
        const P_PID: u64 = 1;
        const WNOHANG: u64 = 1;
        let mut si = [0u8; 128];
        const WEXITED: u64 = 4;
        match call(
            Syscall::Waitid.raw(),
            a3(P_PID, 4242, si.as_mut_ptr() as u64, WNOHANG | WEXITED),
        ) {
            Some(v) if v == ECHILD => Ok(()),
            _ => Err("waitid(P_PID, WNOHANG) with no child must return -ECHILD"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_waitid_ppid_no_child);

fn smoke_abi_proc2_waitid_blocking_without_executor_echild() -> TestResult {
    with_setup(|| {
        // waitid with NO WNOHANG and no child must not claim a successful
        // reap: that would leave a zeroed siginfo_t which userspace reads as
        // an unknown child state. Linux returns ECHILD when no eligible child
        // exists; the kernel-test harness has no executor on which to park.
        const P_ALL: u64 = 0;
        let mut si = [0u8; 128];
        const WEXITED: u64 = 4;
        match call(
            Syscall::Waitid.raw(),
            a3(P_ALL, 0, si.as_mut_ptr() as u64, WEXITED),
        ) {
            Some(v) if v == ECHILD => Ok(()),
            _ => Err("waitid without a child/executor did not return -ECHILD"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_waitid_blocking_without_executor_echild
);

// ── waitid(2) — WNOWAIT peek leaves the zombie reapable ──

fn smoke_abi_proc2_waitid_wnowait_peek_keeps_zombie() -> TestResult {
    with_setup(|| {
        // systemd PID 1's SIGCHLD dispatch: waitid(P_ALL, WEXITED|WNOHANG|
        // WNOWAIT) peeks the dead child, then reads /proc/<pid>/stat (PPid
        // — the "is this my child" check), and only afterwards reaps with
        // waitid(P_PID, ..., WEXITED). The peek must NOT consume the exit
        // or drop the /proc entry — a consuming peek turns the PPid check
        // into ESRCH ("Can't determine if process N is our child").
        const P_PID: u64 = 1;
        const WNOHANG: u64 = 1;
        const WEXITED: u64 = 4;
        const WNOWAIT: u64 = 0x0100_0000;
        const CHILD: u64 = 4243;
        // Synthetic exited child: registered zombie task + parent-of row +
        // a staged pending-exit entry (wstatus: exited, code 3).
        crate::handlers::register_task_to_pid(CHILD, CHILD);
        crate::handlers::register_pid_task_mapping(CHILD, CHILD);
        if crate::task::task_get(CHILD).is_none() {
            let _ = crate::task::Task::new_registered(CHILD, CHILD);
        }
        crate::task::mark_zombie(CHILD);
        crate::handlers::__test_inject_parent_of(CHILD, FAKE_TASK);
        crate::handlers::__test_stage_pending_exit(FAKE_TASK, CHILD, 3 << 8);
        // Peek: reports the child without reaping.
        let mut si = [0u8; 128];
        let args = a3(
            P_PID,
            CHILD,
            si.as_mut_ptr() as u64,
            WNOHANG | WEXITED | WNOWAIT,
        );
        match call(Syscall::Waitid.raw(), args) {
            Some(0) => {}
            _ => return Err("waitid(WNOWAIT) did not return 0"),
        }
        let si_pid = i32::from_ne_bytes(si[16..20].try_into().unwrap());
        let si_status = i32::from_ne_bytes(si[24..28].try_into().unwrap());
        if si_pid != CHILD as i32 {
            return Err("waitid(WNOWAIT) did not report the zombie child");
        }
        if si_status != 3 {
            return Err("waitid(WNOWAIT) si_status is not the exit code");
        }
        // Between peek and reap the zombie stays /proc-visible with
        // state Z and its real parent (what systemd's PPid check reads).
        let info =
            crate::handlers::proc_task_info(CHILD, narf_filesystem::procfs::TaskInfoQuery::Basic)
                .ok_or("zombie /proc entry vanished after the WNOWAIT peek")?;
        if info.state != 'Z' {
            return Err("unreaped zombie must report /proc state Z");
        }
        if info.ppid != FAKE_TASK {
            return Err("zombie /proc PPid is not the real parent");
        }
        // The real reap still finds the child — the peek consumed nothing.
        let mut si2 = [0u8; 128];
        let args = a3(P_PID, CHILD, si2.as_mut_ptr() as u64, WNOHANG | WEXITED);
        match call(Syscall::Waitid.raw(), args) {
            Some(0) => {}
            _ => return Err("post-peek reap waitid did not return 0"),
        }
        if i32::from_ne_bytes(si2[16..20].try_into().unwrap()) != CHILD as i32 {
            return Err("WNOWAIT peek consumed the exit — child not reapable");
        }
        // Fully reaped now: the child no longer exists, so another peek is
        // -ECHILD. Linux's waitid wrapper still writes a zero-result siginfo
        // on the error path. (The reaped pid has no task, so notask_error
        // stays -ECHILD.) This asserted 0 before waitid grew wait4's
        // no-eligible-child gate.
        let mut si3 = [0u8; 128];
        let args = a3(
            P_PID,
            CHILD,
            si3.as_mut_ptr() as u64,
            WNOHANG | WEXITED | WNOWAIT,
        );
        match call(Syscall::Waitid.raw(), args) {
            Some(v) if v == ECHILD => {}
            _ => return Err("post-reap waitid must return -ECHILD"),
        }
        if i32::from_ne_bytes(si3[16..20].try_into().unwrap()) != 0 {
            return Err("post-reap peek still reported the reaped child");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_waitid_wnowait_peek_keeps_zombie
);

/// A parent that waits for none of its children may have any number of them: the
/// list of what became of them grows under a spinlock, past what one piece of
/// contiguous memory holds.
fn smoke_abi_proc2_many_children_go_unwaited_for() -> TestResult {
    use crate::handlers::{
        __test_clear_pending_exits, __test_pending_exit_status,
        __test_stage_pending_exit_with_signal,
    };
    const PARENT: u64 = 0x5eed_0000_4f00;
    const CHILDREN: u64 = 300_000;
    const SIGCHLD: u8 = 17;
    for child in 1..=CHILDREN {
        __test_stage_pending_exit_with_signal(PARENT, child, (child % 200) as i32, SIGCHLD);
    }
    let kept = [1, CHILDREN / 2, CHILDREN]
        .into_iter()
        .all(|child| __test_pending_exit_status(PARENT, child) == Some((child % 200) as i32));
    __test_clear_pending_exits(PARENT);
    if !kept {
        return TestResult::Fail("the exit of a child was lost");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_many_children_go_unwaited_for);

// ── /proc/<pid> visibility across the whole fork→exit→reap lifecycle ──

fn smoke_abi_proc2_proc_visible_running_and_zombie_child() -> TestResult {
    with_setup(|| {
        // systemd PID 1's post-fork child check: right after fork returns
        // pid N, service_set_main_pidref reads /proc/<N>/stat's PPid
        // (pid_get_ppid) — while the child is actively RUNNING on another
        // CPU. A currently-polled task is popped off its per-CPU ready
        // queue, so proc_task_info must resolve it through the task
        // registry (spawn→reap window), not the queue scans; a miss maps
        // to ESRCH ("Can't determine if process N is our child").
        //
        // Model the exact shape: a registered RUNNING Task with a real
        // pid→tid binding (tid != pid, like every forked child) that is
        // on NO ready queue and is NOT the caller.
        const P_PID: u64 = 1;
        const WNOHANG: u64 = 1;
        const WEXITED: u64 = 4;
        const CHILD_PID: u64 = 4245;
        const CHILD_TID: u64 = 4501;
        crate::handlers::register_pid_task_mapping(CHILD_PID, CHILD_TID);
        if crate::task::task_get(CHILD_TID).is_none() {
            let _ = crate::task::Task::new_registered(CHILD_TID, CHILD_PID);
        }
        crate::handlers::__test_inject_parent_of(CHILD_PID, FAKE_TASK);
        // (1) Running child (off-queue, off-CPU-locally): /proc resolves
        // with state R and the real parent in PPid.
        let info = crate::handlers::proc_task_info(
            CHILD_PID,
            narf_filesystem::procfs::TaskInfoQuery::Basic,
        )
        .ok_or("/proc entry missing for a registered RUNNING child (off-queue)")?;
        if info.state != 'R' {
            return Err("running child must report /proc state R");
        }
        if info.ppid != FAKE_TASK {
            return Err("running child /proc PPid is not the real parent");
        }
        // (2) Instant exit (the modprobe@ shape): the zombie stays
        // /proc-visible with state Z + PPid until the parent reaps.
        crate::task::mark_zombie(CHILD_TID);
        crate::handlers::__test_stage_pending_exit(FAKE_TASK, CHILD_PID, 0);
        let info = crate::handlers::proc_task_info(
            CHILD_PID,
            narf_filesystem::procfs::TaskInfoQuery::Basic,
        )
        .ok_or("/proc entry vanished for an unreaped zombie child")?;
        if info.state != 'Z' {
            return Err("unreaped zombie must report /proc state Z");
        }
        if info.ppid != FAKE_TASK {
            return Err("zombie child /proc PPid is not the real parent");
        }
        // (3) Reap: waitid(P_PID, WEXITED) consumes the zombie; the pid
        // drops out of /proc (no stale visibility after release).
        let mut si = [0u8; 128];
        let args = a3(P_PID, CHILD_PID, si.as_mut_ptr() as u64, WNOHANG | WEXITED);
        match call(Syscall::Waitid.raw(), args) {
            Some(0) => {}
            _ => return Err("waitid reap of the zombie child did not return 0"),
        }
        if i32::from_ne_bytes(si[16..20].try_into().unwrap()) != CHILD_PID as i32 {
            return Err("waitid did not reap the zombie child");
        }
        if crate::handlers::proc_task_info(CHILD_PID, narf_filesystem::procfs::TaskInfoQuery::Basic)
            .is_some()
        {
            return Err("reaped pid must not stay /proc-visible");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_proc_visible_running_and_zombie_child
);

// ── /proc/<pid> must not resolve a scheduler TaskId with no pid ──

/// Release for the probe task below: set once the test has taken its
/// reading, so the probe's slot drops on the next executor round instead
/// of spinning on `yield_now` for the rest of the test binary.
static UNMAPPED_PID_PROBE_STOP: AtomicBool = AtomicBool::new(false);

fn smoke_abi_proc2_unmapped_pid_must_not_resolve_queued_task() -> TestResult {
    with_setup(|| {
        // Issue #3081: /proc/<tid>/stat for a reaped thread stayed open
        // because proc_task_info's liveness fallback answered for ANY
        // queued scheduler task id, and scheduler TaskIds share the
        // small-number space with process ids. A parked kernel task (no
        // pid binding at all) therefore made its TaskId resolve as a
        // /proc pid. Model it exactly: spawn a kernel task that parks,
        // then ask proc_task_info for its TaskId as a pid.
        let outcome = (|| -> Result<(), &'static str> {
            UNMAPPED_PID_PROBE_STOP.store(false, Ordering::Relaxed);
            let probe = narf_scheduler::spawn(async {
                while !UNMAPPED_PID_PROBE_STOP.load(Ordering::Relaxed) {
                    narf_scheduler::yield_now().await;
                }
            });
            let probe = probe.raw();
            // Precondition: the probe is visible to the queue scan but
            // carries no pid binding — a kernel task, not a process.
            if !narf_scheduler::all_task_ids()
                .iter()
                .any(|t| t.raw() == probe)
            {
                return Err("probe task is not in the scheduler queue scan");
            }
            if crate::handlers::pid_to_task_raw(probe).is_some()
                || crate::handlers::task_to_pid_raw(probe).is_some()
            {
                return Err("probe TaskId unexpectedly carries a pid binding");
            }
            if crate::handlers::proc_task_info(
                probe,
                narf_filesystem::procfs::TaskInfoQuery::Identity,
            )
            .is_some()
            {
                return Err("unmapped pid resolved through a queued kernel task id");
            }
            Ok(())
        })();
        // Release the probe on every path so its slot drops promptly.
        UNMAPPED_PID_PROBE_STOP.store(true, Ordering::Relaxed);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_unmapped_pid_must_not_resolve_queued_task
);

// ── unshare(2) — mount-namespace arm (CLONE_NEWNS) ──

fn smoke_abi_proc2_unshare_newns() -> TestResult {
    with_setup(|| {
        // unshare(CLONE_NEWNS) takes the feature-independent mount-namespace
        // arm: it inits the per-task mount-ns table, snapshots the global
        // mounts, records the entry (any = true) and returns 0. The base file
        // only covers the flags == 0 no-op success.
        const CLONE_NEWNS: u64 = 0x0002_0000;
        let result = match call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) {
            Some(0) => Ok(()),
            _ => Err("unshare(CLONE_NEWNS) did not return 0"),
        };
        crate::handlers::clear_current_mount_namespace_for_test();
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_unshare_newns);

fn smoke_abi_proc2_unshare_newns_copies_current_namespace() -> TestResult {
    with_setup(|| {
        const CLONE_NEWNS: u64 = 0x0002_0000;
        let result = (|| {
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("first unshare(CLONE_NEWNS) failed");
            }
            let first = match crate::handlers::current_mount_namespace() {
                Some(ns) => ns,
                None => return Err("first unshare did not install a namespace"),
            };
            let auth = narf_filesystem::bootstrap_mount_authority();
            let private: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FsInstance> =
                narf_lib::tcb_arena::TcbArc::new(narf_filesystem::VirtiofsMount::new(
                    "nested-private",
                ));
            if first.mount_arc(&auth, "/nested-private", private).is_err() {
                return Err("private mount setup failed");
            }
            if call(Syscall::Unshare.raw(), a0(CLONE_NEWNS)) != Some(0) {
                return Err("second unshare(CLONE_NEWNS) failed");
            }
            let second = match crate::handlers::current_mount_namespace() {
                Some(ns) => ns,
                None => return Err("second unshare did not install a namespace"),
            };
            if alloc::sync::Arc::ptr_eq(&first, &second) {
                return Err("unshare must create an independent mount table");
            }
            match second.resolve_absolute("/nested-private", |fs, rel| {
                rel.is_empty() && fs.name() == "nested-private"
            }) {
                Some(true) => Ok(()),
                _ => Err("nested unshare must copy mounts from the current namespace"),
            }
        })();
        crate::handlers::clear_current_mount_namespace_for_test();
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_unshare_newns_copies_current_namespace
);

// ── prctl PR_SET/GET_PDEATHSIG + PR_SET/GET_CHILD_SUBREAPER ──

fn smoke_abi_proc2_prctl_pdeathsig_roundtrip() -> TestResult {
    with_setup(|| {
        // set(SIGUSR1=10) → get reads 10 back through the int pointer.
        if call(Syscall::Prctl.raw(), a1(1, 10)) != Some(0) {
            return Err("PR_SET_PDEATHSIG(10) should return 0");
        }
        let mut out: i32 = -1;
        if call(Syscall::Prctl.raw(), a1(2, &mut out as *mut i32 as u64)) != Some(0) || out != 10 {
            return Err("PR_GET_PDEATHSIG must read back 10");
        }
        // 0 clears. 64 (SIGRTMAX) is a VALID signal now (bit-N-1 fits
        // 1..=64); 65 is the out-of-range probe.
        if call(Syscall::Prctl.raw(), a1(1, 0)) != Some(0) {
            return Err("PR_SET_PDEATHSIG(0) should clear and return 0");
        }
        if call(Syscall::Prctl.raw(), a1(1, 64)) != Some(0) {
            return Err("PR_SET_PDEATHSIG(64=SIGRTMAX) should return 0");
        }
        if call(Syscall::Prctl.raw(), a1(1, 65)) != Some(-22) {
            return Err("PR_SET_PDEATHSIG(65) should return -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_prctl_pdeathsig_roundtrip);

fn smoke_abi_proc2_prctl_subreaper_roundtrip() -> TestResult {
    with_setup(|| {
        if call(Syscall::Prctl.raw(), a1(36, 1)) != Some(0) {
            return Err("PR_SET_CHILD_SUBREAPER(1) should return 0");
        }
        let mut out: i32 = 0;
        if call(Syscall::Prctl.raw(), a1(37, &mut out as *mut i32 as u64)) != Some(0) || out != 1 {
            return Err("PR_GET_CHILD_SUBREAPER must read back 1");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_prctl_subreaper_roundtrip);

// ── pdeathsig delivery + subreaper reparenting on parent exit ──
//
// Three synthetic tasks: SUB (subreaper) ← MID ← KID(pdeathsig=10).
// Orphanizing MID must (a) deliver KID's death signal and (b) retarget
// KID's parent row to SUB instead of dropping it.
fn smoke_abi_proc2_pdeathsig_and_subreaper_on_exit() -> TestResult {
    with_setup(|| {
        const SUB: u64 = 0x7A00;
        const MID: u64 = 0x7A01;
        const KID: u64 = 0x7A02;
        for t in [SUB, MID, KID] {
            crate::handlers::register_task_to_pid(t, t);
            crate::handlers::register_pid_task_mapping(t, t);
            if crate::task::task_get(t).is_none() {
                let _ = crate::task::Task::new_registered(t, t);
            }
        }
        crate::handlers::__test_parent_of_set_with_signal(KID, MID, 10);
        crate::handlers::__test_inject_parent_of(MID, SUB);
        // Switch identity to configure per-task prctl state through the
        // real syscall: SUB volunteers as subreaper, KID arms pdeathsig.
        set_task(SUB);
        if call(Syscall::Prctl.raw(), a1(36, 1)) != Some(0) {
            return Err("subreaper prctl on SUB failed");
        }
        set_task(KID);
        if call(Syscall::Prctl.raw(), a1(1, 10)) != Some(0) {
            return Err("pdeathsig prctl on KID failed");
        }
        set_task(FAKE_TASK);
        // MID dies.
        crate::handlers::__test_orphanize_children_of(MID);
        if crate::handlers::signal_pending_of(KID) & crate::handlers::sig_bit(10) == 0 {
            return Err("KID must receive its pdeathsig when MID exits");
        }
        let reparented = crate::handlers::__test_parent_link(KID);
        // Release the synthetic tasks — the refcounted TASKS registry is
        // NOT swept by setup()/teardown(), and stale entries are exactly
        // the persistent-state class behind the pause_neg ordering saga
        // (see the kernel-test-suite pitfalls note).
        for t in [SUB, MID, KID] {
            crate::handlers::release_reaped_task(t);
        }
        if reparented != Some((SUB, 17)) {
            return Err("external reparent did not reset the child signal to SIGCHLD");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_pdeathsig_and_subreaper_on_exit
);
fn smoke_abi_proc2_threaded_reparent_preserves_clone_signal() -> TestResult {
    with_setup(|| {
        const GROUP: u64 = 0x7B00;
        const LEADER: u64 = 0x7B01;
        const SIBLING: u64 = 0x7B02;
        const CHILD: u64 = 0x7B03;
        const SIGUSR1: u8 = 10;

        for task in [LEADER, SIBLING, CHILD] {
            let _ = crate::task::Task::new_registered(task, task);
        }
        crate::handlers::register_pid_task_mapping(GROUP, LEADER);
        crate::handlers::register_task_to_pid(SIBLING, GROUP);
        crate::handlers::__test_parent_of_set_with_signal(CHILD, SIBLING, SIGUSR1);

        crate::handlers::__test_orphanize_children_of(SIBLING);
        let link = crate::handlers::__test_parent_link(CHILD);
        for task in [LEADER, SIBLING, CHILD] {
            crate::task::release_task(task);
        }
        if link != Some((LEADER, SIGUSR1)) {
            return Err("threaded reparent did not preserve the clone exit signal");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_threaded_reparent_preserves_clone_signal
);

// ── /proc/<pid>/* end-to-end renderer coverage ──────────────────────
//
// The per-pid procfs renderers (stat/status/statm/comm/cmdline, the fd/
// directory and the root magic symlink) live behind private structs in
// `narf_filesystem::procfs`; the only public seam that drives the FULL
// stack (path resolver → the kernel task_info hook → renderer) is a real
// `open("<base>/<pid>/<file>")` + `read()` against a mounted `ProcFs`.
// `with_procfs` mounts ProcFs at a pid-unique base (so a boot-mounted
// `/proc` never makes the mount `Busy`), wires only the hooks the
// renderers need (TASK_INFO/CURRENT_PID/LIST_PIDS + FD_PATH via the
// snapshot/restore seam), registers a synthetic task with a KNOWN comm /
// argv / parent, and asserts the rendered output matches that known state
// — field counts + key fields, never brittle full strings. pid == tid
// identity (like FAKE_TASK) so the TaskId-keyed comm/argv/fd tables and
// the pid-keyed PARENT_OF row agree. The FD_PATH hook is as it was on exit.

/// Wire the procfs per-pid hooks to the real handlers, mount `ProcFs` at a
/// UNIQUE per-pid path, run `body` (passed that mount base, e.g.
/// `/proc_test_22343`), then unmount + release the synthetic task and undo
/// every hook this helper installs.
///
/// Two properties this helper must preserve for the full kernel-test run:
///
///   * **Mount is Busy-proof.** In the full boot `/proc` is already
///     mounted, so `registry().mount("/proc", ..)` returns `Busy`. Mounting
///     at a pid-unique base (`/proc_test_<pid>`) always succeeds and still
///     drives the identical resolver → task_info hook → renderer stack,
///     because ProcFs resolves paths relative to its mount point.
///
///   * **No leaked global hook state.** The procfs hook slots are
///     process-global `AtomicUsize` fn-pointer stores with no boot-time
///     install in a `kernel-test` build (the harness runs before
///     `install_all_hooks`). `install_proc_ext_hooks` / `install_proc_path_hooks`
///     would leave EXE_PATH / CWD_PATH / ENVIRON installed, which the filesystem
///     crate's `smoke_magic_links_empty_without_hook` and
///     `smoke_environ_empty_without_hook` tests assert are ABSENT. So this helper installs only what the
///     renderers under test need and what it can undo:
///       - `install_proc_hooks` (TASK_INFO / CURRENT_PID / LIST_PIDS) — no
///         test asserts these absent, and `pid_resolve`/`current_outer_pid`
///         fall back to identity when the pidns hooks are unset, so numeric
///         `/proc/<pid>/*` and `/proc/self/*` both resolve without them.
///       - FD_PATH — the only ext/path hook needed here (the fd-symlink
///         test). It is the one hook with a snapshot/restore seam, so it is
///         saved before and restored after every call.
///
/// The exe/cwd/root magic links and the ext (rlimits/nice/environ/auxv)
/// hooks are deliberately NOT installed: root defaults to "/" un-hooked and
/// no test here reads exe/cwd/environ/rlimits.
fn with_procfs(
    pid: u64,
    comm: &str,
    argv: &[&str],
    parent: u64,
    body: impl FnOnce(&str) -> Result<(), &'static str>,
) -> TestResult {
    setup();
    // Kernel-test fixture: hands the syscall entry point kernel `.rodata` /
    // stack pointers as stand-in user buffers. See
    // `handlers::kernel_buffers_guard` and `with_setup`, which does the same
    // for the tests that use the closure form of this harness.
    let _kbuf = crate::handlers::kernel_buffers_guard();
    // FD_PATH: snapshot so we can restore the exact prior slot after the test.
    // Install by re-pointing through the restore seam.
    let fd_path_prev = narf_filesystem::procfs::__test_fd_path_hook_snapshot();
    narf_filesystem::procfs::__test_fd_path_hook_restore(crate::handlers::fd_path_of as usize);
    // Synthetic task with pid == tid identity + a real registry entry so
    // proc_task_info's liveness gate resolves it in every state.
    if pid != FAKE_TASK {
        crate::handlers::register_task_to_pid(pid, pid);
        crate::handlers::register_pid_task_mapping(pid, pid);
        if crate::task::task_get(pid).is_none() {
            let _ = crate::task::Task::new_registered(pid, pid);
        }
    }
    crate::handlers::set_proc_comm(pid, comm);
    crate::handlers::set_proc_argv(pid, argv);
    crate::handlers::__test_inject_parent_of(pid, parent);

    // Pid-unique mount base so a boot-mounted (or prior-test) `/proc` never
    // makes this `Busy`.
    let base = alloc::format!("/proc_test_{}", pid);
    let auth = bootstrap_mount_authority();
    let handle = match registry().mount(&auth, &base, narf_filesystem::procfs::ProcFs) {
        Ok(h) => h,
        Err(_) => {
            narf_filesystem::procfs::__test_fd_path_hook_restore(fd_path_prev);
            teardown();
            return TestResult::Fail("procfs mount failed");
        }
    };
    let outcome = body(&base);
    let _ = registry().unmount(&handle, &base);
    // Undo the FD_PATH install.
    narf_filesystem::procfs::__test_fd_path_hook_restore(fd_path_prev);
    if pid != FAKE_TASK {
        crate::handlers::release_reaped_task(pid);
    }
    teardown();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

/// Read a whole small `/proc` file into `out`, returning the byte count.
/// `path` is the NUL-terminated absolute path bytes. The per-pid renderers
/// are all well under 4 KiB, so a single read at offset 0 captures the
/// entire file.
pub(crate) fn read_proc_file(path: &[u8], out: &mut [u8]) -> Result<usize, &'static str> {
    let fd = match call_open(path.as_ptr() as u64, 0) {
        Some(fd) if fd >= 0 => fd as u64,
        _ => return Err("open of /proc file failed"),
    };
    let n = match call(
        Syscall::Read.raw(),
        a2(fd, out.as_mut_ptr() as u64, out.len() as u64),
    ) {
        Some(n) if n >= 0 => n as usize,
        _ => return Err("read of /proc file failed"),
    };
    Ok(n)
}

// ── /proc/<pid>/stat — field count + leading fields match known state ──

fn smoke_abi_proc2_pid_stat_fields() -> TestResult {
    const PID: u64 = 0x5747;
    const PARENT: u64 = 0x5740;
    with_procfs(PID, "statproc", &["statproc"], PARENT, |base| {
        let mut buf = [0u8; 512];
        let path = alloc::format!("{}/{}/stat\0", base, PID);
        let n = read_proc_file(path.as_bytes(), &mut buf)?;
        let s = core::str::from_utf8(&buf[..n]).map_err(|_| "stat not utf-8")?;
        let line = s.trim_end_matches('\n');
        // The comm field is parenthesised and may contain spaces; Linux
        // parsers split on the LAST ')'. pid before '(', the rest after.
        let open = line.find('(').ok_or("stat missing '(' around comm")?;
        let close = line.rfind(')').ok_or("stat missing ')' around comm")?;
        let pid_field = line[..open].trim();
        let comm_field = &line[open + 1..close];
        let rest: alloc::vec::Vec<&str> = line[close + 1..].split_whitespace().collect();
        // Field 1: pid echoes /proc/<N>.
        if pid_field != "22343" {
            return Err("stat field 1 (pid) does not echo /proc/<N>");
        }
        // Field 2: comm without the parens.
        if comm_field != "statproc" {
            return Err("stat comm field does not match the known comm");
        }
        // After the comm there are 50 more fields (Linux has 52 total; we
        // render the full 52-column line). rest[0]=state, [1]=ppid,
        // [2]=pgrp, [3]=session.
        if rest.len() != 50 {
            return Err("stat must render 50 fields after (comm)");
        }
        if rest[0] != "R" {
            return Err("stat state field (3) is not R for a running task");
        }
        if rest[1] != "22336" {
            return Err("stat ppid field (4) does not match the injected parent");
        }
        // pgrp + session are non-negative integers.
        if rest[2].parse::<u64>().is_err() || rest[3].parse::<u64>().is_err() {
            return Err("stat pgrp/session fields (5/6) are not integers");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_pid_stat_fields);

// ── /proc/<pid>/status — key lines present + consistent with stat ──

fn smoke_abi_proc2_pid_status_lines() -> TestResult {
    const PID: u64 = 0x5748;
    const PARENT: u64 = 0x5741;
    with_procfs(PID, "statusproc", &["statusproc"], PARENT, |base| {
        let mut buf = [0u8; 4096];
        let path = alloc::format!("{}/{}/status\0", base, PID);
        let n = read_proc_file(path.as_bytes(), &mut buf)?;
        let s = core::str::from_utf8(&buf[..n]).map_err(|_| "status not utf-8")?;
        // Name: matches comm.
        let name = s
            .lines()
            .find_map(|l| l.strip_prefix("Name:\t"))
            .ok_or("status missing Name: line")?;
        if name != "statusproc" {
            return Err("status Name: does not match the known comm");
        }
        // State: leading char R (running).
        let state = s
            .lines()
            .find_map(|l| l.strip_prefix("State:\t"))
            .ok_or("status missing State: line")?;
        if !state.starts_with('R') {
            return Err("status State: is not R for a running task");
        }
        // Pid: echoes /proc/<N>.
        let pidl = s
            .lines()
            .find_map(|l| l.strip_prefix("Pid:\t"))
            .ok_or("status missing Pid: line")?;
        if pidl.trim() != "22344" {
            return Err("status Pid: does not echo /proc/<N>");
        }
        // PPid: matches the injected parent (0x5741 = 22337).
        let ppidl = s
            .lines()
            .find_map(|l| l.strip_prefix("PPid:\t"))
            .ok_or("status missing PPid: line")?;
        if ppidl.trim() != "22337" {
            return Err("status PPid: does not match the injected parent");
        }
        // Uid:/Gid: are 4-column tab-separated quads of integers.
        for key in ["Uid:\t", "Gid:\t"] {
            let l = s
                .lines()
                .find_map(|l| l.strip_prefix(key))
                .ok_or("status missing Uid:/Gid: line")?;
            let cols: alloc::vec::Vec<&str> = l.split('\t').collect();
            if cols.len() != 4 || cols.iter().any(|c| c.parse::<u32>().is_err()) {
                return Err("status Uid:/Gid: is not a 4-column integer quad");
            }
        }
        // `task_mem` is for a task with an mm only.
        if s.lines().any(|l| l.starts_with("VmSize:")) {
            return Err("status has memory lines for a task without any");
        }
        install_test_address_space()?;
        set_task(PID);
        let n = read_proc_file(path.as_bytes(), &mut buf)?;
        let s = core::str::from_utf8(&buf[..n]).map_err(|_| "status not utf-8")?;
        // VmSize:/VmRSS: present and " kB"-suffixed.
        for key in ["VmSize:", "VmRSS:"] {
            let l = s
                .lines()
                .find(|l| l.starts_with(key))
                .ok_or("status missing VmSize:/VmRSS: line")?;
            if !l.trim_end().ends_with("kB") {
                return Err("status VmSize:/VmRSS: is not kB-suffixed");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_pid_status_lines);

// ── /proc/<pid>/statm — exactly 7 integer fields ──

fn smoke_abi_proc2_pid_statm_seven_ints() -> TestResult {
    const PID: u64 = 0x5749;
    with_procfs(PID, "statmproc", &["statmproc"], 0, |base| {
        let mut buf = [0u8; 256];
        let path = alloc::format!("{}/{}/statm\0", base, PID);
        let n = read_proc_file(path.as_bytes(), &mut buf)?;
        let s = core::str::from_utf8(&buf[..n]).map_err(|_| "statm not utf-8")?;
        let line = s.trim_end_matches('\n');
        let fields: alloc::vec::Vec<&str> = line.split(' ').collect();
        if fields.len() != 7 {
            return Err("statm must render exactly 7 space-separated fields");
        }
        if fields.iter().any(|f| f.parse::<u64>().is_err()) {
            return Err("statm fields must all be non-negative integers");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_pid_statm_seven_ints);

fn smoke_abi_proc2_lightweight_queries_keep_identity_and_counters() -> TestResult {
    use narf_filesystem::procfs::TaskInfoQuery;
    const PID: u64 = 0x574b;
    with_procfs(PID, "proc-light", &["proc-light", "argument"], 0, |_| {
        let identity = crate::handlers::proc_task_info(PID, TaskInfoQuery::Identity)
            .ok_or("identity query lost live PID")?;
        let statm = crate::handlers::proc_task_info(PID, TaskInfoQuery::Statm)
            .ok_or("statm query lost live PID")?;
        let full = crate::handlers::proc_task_info(PID, TaskInfoQuery::Basic)
            .ok_or("basic query lost live PID")?;
        let stat = crate::handlers::proc_task_info(PID, TaskInfoQuery::Stat)
            .ok_or("stat query lost live PID")?;
        let cmdline = crate::handlers::proc_task_info(PID, TaskInfoQuery::Cmdline)
            .ok_or("cmdline query lost live PID")?;
        for query in [TaskInfoQuery::Maps, TaskInfoQuery::Vmas] {
            let maps =
                crate::handlers::proc_task_info(PID, query).ok_or("maps query lost live PID")?;
            if maps.pid != full.pid
                || maps.mm_identity != full.mm_identity
                || !maps.cmdline.is_empty()
                || !maps.comm.is_empty()
                || maps.num_threads != 0
                || maps.fd_table_size != 0
            {
                return Err("maps query lost mm identity or built unrelated status metadata");
            }
        }
        let stat_fields = |i: &narf_filesystem::procfs::ProcTaskInfo| {
            [
                i.pid,
                i.ppid,
                i.pgrp,
                i.session,
                i.tty_nr,
                i.tpgid as u64,
                i.utime_ticks,
                i.stime_ticks,
                i.num_threads,
                i.starttime_ticks,
                i.vm_size_bytes,
                i.resident_pages,
                u64::from(i.processor),
            ]
        };
        if stat_fields(&stat) != stat_fields(&full)
            || stat.comm != full.comm
            || stat.state != full.state
            || !stat.cmdline.is_empty()
            || !stat.vmas.is_empty()
            || stat.fd_table_size != 0
            || stat.caps != [0; 5]
        {
            return Err("stat query changed rendered fields or built unrelated status metadata");
        }
        if cmdline.cmdline != full.cmdline
            || !cmdline.comm.is_empty()
            || !cmdline.vmas.is_empty()
            || cmdline.fd_table_size != 0
            || cmdline.vm_size_bytes != 0
        {
            return Err("cmdline query changed argv or built unrelated process metadata");
        }
        if identity.pid != full.pid
            || identity.comm != "proc-light"
            || (identity.uid, identity.gid) != (full.uid, full.gid)
            || !identity.cmdline.is_empty()
            || !identity.vmas.is_empty()
            || identity.num_threads != 0
            || identity.fd_table_size != 0
        {
            return Err("identity query changed ownership or built unrelated process fields");
        }
        if (
            statm.vm_size_bytes,
            statm.resident_pages,
            statm.shared_resident_pages,
            statm.text_pages,
            statm.data_stack_bytes,
        ) != (
            full.vm_size_bytes,
            full.resident_pages,
            full.shared_resident_pages,
            full.text_pages,
            full.data_stack_bytes,
        ) || !statm.cmdline.is_empty()
            || !statm.comm.is_empty()
            || statm.num_threads != 0
            || statm.fd_table_size != 0
            || full.cmdline.is_empty()
        {
            return Err("statm query lost counters or built unrelated process fields");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/proc_snapshot",
    smoke_abi_proc2_lightweight_queries_keep_identity_and_counters
);

// ── /proc/<pid>/comm — matches the process comm (+ 15-byte truncation) ──

fn smoke_abi_proc2_pid_comm_matches() -> TestResult {
    const PID: u64 = 0x574a;
    with_procfs(PID, "commproc", &["commproc"], 0, |base| {
        let mut buf = [0u8; 64];
        let path = alloc::format!("{}/{}/comm\0", base, PID);
        let n = read_proc_file(path.as_bytes(), &mut buf)?;
        let s = core::str::from_utf8(&buf[..n]).map_err(|_| "comm not utf-8")?;
        if s.trim_end_matches('\n') == "commproc" {
            Ok(())
        } else {
            Err("/proc/<pid>/comm did not match the known comm")
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_pid_comm_matches);

// ── comm_matches_selectors: the trace_comm= selector grammar ──
// Shared by proc_comm_of_task_matches (syscall trace) and the UNIXENQ/UNIXACC
// latency filter (unix_latency_line_wanted). Prefix by default; `$` = exact;
// comma-separated = any-of; empty selectors never match.
fn smoke_comm_matches_selectors_grammar() -> TestResult {
    use crate::handlers::comm_matches_selectors as m;
    // (comm, selectors, expected). Covers prefix, `$` exact, comma any-of, and
    // the empty-selector guard (an empty filter — or a stray trailing comma —
    // must never silently widen the trace to everything).
    let cases: &[(&str, &str, bool)] = &[
        ("dbus-broker", "dbus-brok", true),
        ("systemd-logind", "dbus-brok", false),
        ("kwin_wayland", "kwin_wayland$", true),
        ("kwin_wayland_wrapper", "kwin_wayland$", false),
        (
            "systemd-user-ru",
            "dbus-broker,systemd-user-ru,systemd-logind",
            true,
        ),
        (
            "plasmashell",
            "dbus-broker,systemd-user-ru,systemd-logind",
            false,
        ),
        ("anything", "", false),
        ("dbus-broker", "dbus-brok,", true),
        ("plasmashell", "dbus-brok,", false),
    ];
    for &(comm, selectors, want) in cases {
        if m(comm, selectors) != want {
            return TestResult::Fail("comm_matches_selectors grammar mismatch");
        }
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi", smoke_comm_matches_selectors_grammar);

fn smoke_abi_proc2_pid_comm_truncated_to_15() -> TestResult {
    const PID: u64 = 0x574b;
    // 20 chars in; TASK_COMM_LEN-1 = 15 kept (set_proc_comm truncates).
    with_procfs(PID, "abcdefghijklmnopqrst", &["x"], 0, |base| {
        let mut buf = [0u8; 64];
        let path = alloc::format!("{}/{}/comm\0", base, PID);
        let n = read_proc_file(path.as_bytes(), &mut buf)?;
        let s = core::str::from_utf8(&buf[..n]).map_err(|_| "comm not utf-8")?;
        let name = s.trim_end_matches('\n');
        if name == "abcdefghijklmno" {
            Ok(())
        } else {
            Err("/proc/<pid>/comm was not truncated to 15 bytes")
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_pid_comm_truncated_to_15);

// ── /proc/<pid>/cmdline — NUL-separated argv ──

fn smoke_abi_proc2_pid_cmdline_nul_separated() -> TestResult {
    const PID: u64 = 0x574c;
    with_procfs(PID, "cmdproc", &["/bin/cmdproc", "-x", "arg"], 0, |base| {
        let mut buf = [0u8; 256];
        let path = alloc::format!("{}/{}/cmdline\0", base, PID);
        let n = read_proc_file(path.as_bytes(), &mut buf)?;
        let raw = &buf[..n];
        // Linux /proc/<pid>/cmdline: argv joined by NULs (trailing NUL after
        // the last arg). Split on NUL and drop the empty tail.
        let mut parts: alloc::vec::Vec<&[u8]> = raw.split(|&b| b == 0).collect();
        while parts.last() == Some(&&b""[..]) {
            parts.pop();
        }
        if parts.len() != 3 {
            return Err("cmdline did not split into 3 NUL-separated argv entries");
        }
        if parts[0] != b"/bin/cmdproc" || parts[1] != b"-x" || parts[2] != b"arg" {
            return Err("cmdline argv entries do not match the known argv");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_pid_cmdline_nul_separated);

// ── /proc/<pid>/fd/ — lists open fds; fd/N symlinks to its backing path ──

fn smoke_abi_proc2_pid_fd_lists_and_symlinks() -> TestResult {
    // Use FAKE_TASK (pid == tid) so the fd table the harness opens into is
    // the same TaskId proc_fd_list / fd_path_of resolve.
    with_procfs(FAKE_TASK, "fdproc", &["fdproc"], 0, |base| {
        // Seed a real backing file and open it in the caller's fd table.
        let auth = bootstrap_mount_authority();
        let fs = narf_filesystem::MemFs::with_seeds("fdm", &[("f", b"hi")]);
        let mh = registry()
            .mount(&auth, "/fdm", fs)
            .map_err(|_| "backing memfs mount failed")?;
        let result = (|| {
            let backing = b"/fdm/f\0";
            let srcfd = match call_open(backing.as_ptr() as u64, 0) {
                Some(fd) if fd >= 0 => fd as u32,
                _ => return Err("open of backing file failed"),
            };
            // /proc/<pid>/fd/<srcfd> readlinks to the recorded backing path.
            let link_path = alloc::format!("{}/{}/fd/{}\0", base, FAKE_TASK, srcfd);
            let mut tbuf = [0u8; 128];
            let tn = call_readlink(
                link_path.as_ptr() as u64,
                tbuf.as_mut_ptr() as u64,
                tbuf.len() as u64,
            );
            let tn = match tn {
                Some(v) if v > 0 => v as usize,
                _ => return Err("readlink of /proc/<pid>/fd/<n> failed"),
            };
            let target =
                core::str::from_utf8(&tbuf[..tn]).map_err(|_| "fd link target not utf-8")?;
            if !target.ends_with("/fdm/f") {
                return Err("/proc/<pid>/fd/<n> did not symlink to the backing path");
            }
            // The fd-list hook reports srcfd as an open fd for this task.
            let fds = crate::handlers::proc_fd_list(FAKE_TASK);
            if !fds.contains(&srcfd) {
                return Err("proc_fd_list did not list the freshly opened fd");
            }
            Ok(())
        })();
        let _ = registry().unmount(&mh, "/fdm");
        result
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_pid_fd_lists_and_symlinks
);

// /proc/self/fd/<n> — the "self" magic dir must resolve as an INTERMEDIATE
// down into the fd subtree. This is the exact path glibc's fexecve /
// posix_spawn readlink to turn an fd back into a filename; a regression makes
// a downstream execve() see an empty/absent target (the greeter-teardown
// symptom). Distinct from the explicit-<pid> fd test above: this exercises the
// self→pid magic-dir hop.
fn smoke_abi_proc2_self_fd_readlinks_backing() -> TestResult {
    with_procfs(FAKE_TASK, "selffd", &["selffd"], 0, |base| {
        let auth = bootstrap_mount_authority();
        let fs = narf_filesystem::MemFs::with_seeds("sfdm", &[("f", b"hi")]);
        let mh = registry()
            .mount(&auth, "/sfdm", fs)
            .map_err(|_| "backing memfs mount failed")?;
        let result = (|| {
            let srcfd = match call_open(c"/sfdm/f".as_ptr() as u64, 0) {
                Some(fd) if fd >= 0 => fd as u32,
                _ => return Err("open of backing file failed"),
            };
            let link = alloc::format!("{}/self/fd/{}\0", base, srcfd);
            let mut buf = [0u8; 128];
            let n = match call_readlink(
                link.as_ptr() as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
            ) {
                Some(v) if v > 0 => v as usize,
                Some(0) => return Err("readlink /proc/self/fd/<n> returned EMPTY target"),
                _ => return Err("readlink /proc/self/fd/<n> failed (self magic dir not resolved as intermediate?)"),
            };
            let target = core::str::from_utf8(&buf[..n]).map_err(|_| "fd link target not utf-8")?;
            if target.ends_with("/sfdm/f") {
                Ok(())
            } else {
                Err("/proc/self/fd/<n> did not resolve to the backing path via the self magic dir")
            }
        })();
        let _ = registry().unmount(&mh, "/sfdm");
        result
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_self_fd_readlinks_backing
);

// An fd with NO path-based open (memfd) must still readlink to a NON-EMPTY
// target — Linux renders "/memfd:<name> (deleted)"; NARF renders
// "anon_inode:[...]". An EMPTY target is precisely what would turn a fexecve
// of such an fd into execve("") -> ENOENT, so this guards the never-empty
// invariant for the whole /proc/<pid>/fd surface.
fn smoke_abi_proc2_anon_fd_readlink_nonempty() -> TestResult {
    with_procfs(FAKE_TASK, "anonfd", &["anonfd"], 0, |base| {
        let fd = match call(Syscall::MemfdCreate.raw(), a1(c"t".as_ptr() as u64, 0)) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("memfd_create failed"),
        };
        let link = alloc::format!("{}/{}/fd/{}\0", base, FAKE_TASK, fd);
        let mut buf = [0u8; 128];
        match call_readlink(
            link.as_ptr() as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        ) {
            Some(v) if v > 0 => Ok(()),
            Some(0) => Err("readlink of an anon (memfd) /proc/<pid>/fd/<n> returned EMPTY"),
            _ => Err("readlink of an anon (memfd) /proc/<pid>/fd/<n> failed"),
        }
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_anon_fd_readlink_nonempty
);

// Pathless fds readlink to what Linux's pseudo-filesystem d_dname produces:
// `anon_inode:<name>` for anon_inodefs files, `pipe:[ino]` / `socket:[ino]`
// for pipefs / sockfs with the inode fstat reports. Every one of these used to
// read `anon_inode:[FileOps]` (the trait object's name), so lsof / `ss -p`
// could not tie a socket to its process and an eventfd was indistinguishable
// from a timerfd.
fn smoke_abi_proc2_pathless_fd_links_name_the_file() -> TestResult {
    with_procfs(FAKE_TASK, "fdlinks", &["fdlinks"], 0, |base| {
        let readlink = |fd: u32| -> Result<alloc::string::String, &'static str> {
            let link = alloc::format!("{}/{}/fd/{}\0", base, FAKE_TASK, fd);
            let mut buf = [0u8; 128];
            match call_readlink(
                link.as_ptr() as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
            ) {
                Some(n) if n > 0 => {
                    Ok(alloc::string::String::from_utf8_lossy(&buf[..n as usize]).into_owned())
                }
                _ => Err("readlink of /proc/<pid>/fd/<n> failed"),
            }
        };
        let ino = |fd: u32| {
            crate::fd::with_table(FAKE_TASK, |t| t.get(fd).map(|e| e.ops.ino()))
                .flatten()
                .unwrap_or(0)
        };
        let fd = |r: Option<i64>, what: &'static str| match r {
            Some(fd) if fd >= 0 => Ok(fd as u32),
            _ => Err(what),
        };
        let efd = fd(call(Syscall::Eventfd.raw(), a1(0, 0)), "eventfd")?;
        if readlink(efd)? != "anon_inode:[eventfd]" {
            return Err("eventfd link should be anon_inode:[eventfd]");
        }
        let tfd = fd(
            call(Syscall::TimerfdCreate.raw(), a1(1, 0)),
            "timerfd_create",
        )?;
        if readlink(tfd)? != "anon_inode:[timerfd]" {
            return Err("timerfd link should be anon_inode:[timerfd]");
        }
        let epfd = fd(call(Syscall::EpollCreate.raw(), a0(0)), "epoll_create1")?;
        if readlink(epfd)? != "anon_inode:[eventpoll]" {
            return Err("epoll link should be anon_inode:[eventpoll]");
        }
        let mut pipefd = [0i32; 2];
        if call(Syscall::Pipe2.raw(), a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2");
        }
        let (r, w) = (pipefd[0] as u32, pipefd[1] as u32);
        let pipe_link = alloc::format!("pipe:[{}]", ino(r));
        if ino(r) == 0 || readlink(r)? != pipe_link || readlink(w)? != pipe_link {
            return Err("both pipe ends should link to pipe:[<shared ino>]");
        }
        let sfd = fd(call(Syscall::SocketOpen.raw(), a2(1, 1, 0)), "socket")?;
        if ino(sfd) == 0 || readlink(sfd)? != alloc::format!("socket:[{}]", ino(sfd)) {
            return Err("socket link should be socket:[<ino>]");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_pathless_fd_links_name_the_file
);

/// A memfd is an unlinked file on the internal `shm_mnt`, named
/// `memfd:<name>` (`mm/memfd.c::memfd_alloc_file`), so readlink of its fd
/// gives `d_path`'s `/memfd:<name> (deleted)`; `memfd_secret` gives
/// `/secretmem (deleted)`. That text begins with `/` but names nothing, so
/// the fd-path helpers fexecve and open consult must still report no
/// reopenable path for it, or exec'ing `/proc/self/fd/N` would look the text
/// up instead of running the fd's bytes.
fn smoke_abi_proc2_memfd_fd_link_is_memfd_name_deleted() -> TestResult {
    with_procfs(FAKE_TASK, "memfdlink", &["memfdlink"], 0, |base| {
        let readlink = |fd: u32| -> Result<alloc::string::String, &'static str> {
            let link = alloc::format!("{}/{}/fd/{}\0", base, FAKE_TASK, fd);
            let mut buf = [0u8; 128];
            match call_readlink(
                link.as_ptr() as u64,
                buf.as_mut_ptr() as u64,
                buf.len() as u64,
            ) {
                Some(n) if n > 0 => {
                    Ok(alloc::string::String::from_utf8_lossy(&buf[..n as usize]).into_owned())
                }
                _ => Err("readlink of /proc/<pid>/fd/<n> failed"),
            }
        };
        let mfd = match call(
            Syscall::MemfdCreate.raw(),
            a1(c"narf-test".as_ptr() as u64, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("memfd_create"),
        };
        if readlink(mfd)? != "/memfd:narf-test (deleted)" {
            return Err("memfd link should be /memfd:<name> (deleted)");
        }
        if crate::handlers::fd_path_for_task(FAKE_TASK, mfd).is_some_and(|p| p.starts_with('/')) {
            return Err("a memfd must not report a reopenable / path to exec and open");
        }
        let sfd = match call(Syscall::MemfdSecret.raw(), a0(0)) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("memfd_secret"),
        };
        if readlink(sfd)? != "/secretmem (deleted)" {
            return Err("memfd_secret link should be /secretmem (deleted)");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_memfd_fd_link_is_memfd_name_deleted
);

// A descriptor number freed without close(2) — CLOEXEC at exec, close_range,
// a CLONE_FILES sibling — used to keep its fd→path row, so the next file
// installed at that number readlinked to the OLD file (a pipe end reading
// `/dev/null`). Installing a file must start it with no inherited identity.
fn smoke_abi_proc2_reused_fd_drops_stale_path() -> TestResult {
    with_procfs(FAKE_TASK, "stalefd", &["stalefd"], 0, |base| {
        let ev = match call(Syscall::Eventfd.raw(), a1(0, 0)) {
            Some(fd) if fd >= 0 => fd as u32,
            _ => return Err("eventfd setup"),
        };
        // Free the slot the way exec's CLOEXEC sweep does: the table drops
        // the file, the side table keeps a row.
        crate::mqueue::register_fd_path(FAKE_TASK, ev, "/dev/null", None);
        crate::fd::with_table(FAKE_TASK, |t| t.close(ev));
        let mut pipefd = [0i32; 2];
        if call(Syscall::Pipe2.raw(), a1(pipefd.as_mut_ptr() as u64, 0)) != Some(0) {
            return Err("pipe2");
        }
        if pipefd[0] as u32 != ev {
            return Err("pipe2 did not reuse the lowest free descriptor");
        }
        let link = alloc::format!("{}/{}/fd/{}\0", base, FAKE_TASK, ev);
        let mut buf = [0u8; 64];
        let n = match call_readlink(
            link.as_ptr() as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        ) {
            Some(n) if n > 0 => n as usize,
            _ => return Err("readlink of the reused fd failed"),
        };
        if !buf[..n].starts_with(b"pipe:[") {
            return Err("a reused fd must not readlink to the previous file's path");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_reused_fd_drops_stale_path
);

fn smoke_abi_proc2_fdinfo_uses_live_fd_metadata() -> TestResult {
    with_procfs(FAKE_TASK, "fdinfoproc", &["fdinfoproc"], 0, |base| {
        let auth = bootstrap_mount_authority();
        let fs = narf_filesystem::MemFs::with_seeds("fdinfo-mem", &[("f", b"hello")]);
        let mh = registry()
            .mount(&auth, "/fdinfo-mem", fs)
            .map_err(|_| "fdinfo backing mount failed")?;
        let result = (|| {
            let path = b"/fdinfo-mem/f\0";
            let fd = match call_open(path.as_ptr() as u64, 0o2) {
                Some(fd) if fd >= 0 => fd as u32,
                _ => return Err("fdinfo backing open failed"),
            };
            let ino = crate::fd::with_table(FAKE_TASK, |table| {
                let ino = table.get(fd)?.ops.ino();
                table.set_offset(fd, 37)?;
                table.set_status_flags(fd, 0o2002)?;
                Some(ino)
            })
            .flatten()
            .ok_or("fdinfo entry disappeared")?;
            let mnt_id = crate::mqueue::fd_mount_id(FAKE_TASK, fd)
                .ok_or("fdinfo mount identity was not recorded")?;

            let fdinfo_path = alloc::format!("{}/{}/fdinfo/{}\0", base, FAKE_TASK, fd);
            let mut buf = [0u8; 512];
            let n = read_proc_file(fdinfo_path.as_bytes(), &mut buf)?;
            let text = core::str::from_utf8(&buf[..n]).map_err(|_| "fdinfo not utf-8")?;
            if !text.contains("pos:\t37\n") || !text.contains("flags:\t02002\n") {
                return Err("fdinfo did not expose live offset/status flags");
            }
            if !text.contains(&alloc::format!("mnt_id:\t{}\n", mnt_id))
                || !text.contains(&alloc::format!("ino:\t{}\n", ino))
            {
                return Err("fdinfo did not expose live mount/inode identity");
            }
            Ok(())
        })();
        let _ = registry().unmount(&mh, "/fdinfo-mem");
        result
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_fdinfo_uses_live_fd_metadata
);

// ── /proc/self resolves to the calling pid ──

fn smoke_abi_proc2_proc_self_is_caller() -> TestResult {
    with_procfs(FAKE_TASK, "selfproc", &["selfproc"], 0, |base| {
        // <base>/self/comm must render THIS task's comm — proving /proc/self
        // resolved to the caller's pid (FAKE_TASK).
        let mut buf = [0u8; 64];
        let comm_path = alloc::format!("{}/self/comm\0", base);
        let n = read_proc_file(comm_path.as_bytes(), &mut buf)?;
        let s = core::str::from_utf8(&buf[..n]).map_err(|_| "self/comm not utf-8")?;
        if s.trim_end_matches('\n') != "selfproc" {
            return Err("/proc/self/comm did not render the caller's comm");
        }
        // And <base>/self/stat's pid field 1 equals FAKE_TASK.
        let mut sbuf = [0u8; 512];
        let stat_path = alloc::format!("{}/self/stat\0", base);
        let sn = read_proc_file(stat_path.as_bytes(), &mut sbuf)?;
        let st = core::str::from_utf8(&sbuf[..sn]).map_err(|_| "self/stat not utf-8")?;
        let pid_field = st.split(' ').next().unwrap_or("");
        if pid_field != alloc::format!("{}", FAKE_TASK) {
            return Err("/proc/self/stat pid field is not the caller's pid");
        }
        // Linux procfs magic links report st_size == 0. readlink must still
        // use the caller's buffer and return the complete target.
        let self_path = alloc::format!("{}/self\0", base);
        let mut link_buf = [0u8; 32];
        let link_len = call_readlink(
            self_path.as_ptr() as u64,
            link_buf.as_mut_ptr() as u64,
            link_buf.len() as u64,
        );
        let link_len = match link_len {
            Some(n) if n > 0 => n as usize,
            _ => return Err("readlink of zero-size /proc/self failed"),
        };
        if &link_buf[..link_len] != alloc::format!("{}", FAKE_TASK).as_bytes() {
            return Err("/proc/self readlink target is not the caller's pid");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_proc_self_is_caller);

// ── /proc/<pid>/root symlink defaults to "/" (exe/cwd unimplemented here) ──
//
// exe/cwd render empty when no exec/cwd is recorded for the synthetic task
// (hook_exe_path / hook_cwd_path return None → empty target), so only the
// root magic link — which defaults to "/" — is asserted end-to-end.
fn smoke_abi_proc2_pid_root_symlink_default() -> TestResult {
    const PID: u64 = 0x574d;
    with_procfs(PID, "rootproc", &["rootproc"], 0, |base| {
        let mut buf = [0u8; 64];
        let path = alloc::format!("{}/{}/root\0", base, PID);
        let n = call_readlink(
            path.as_ptr() as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        );
        let n = match n {
            Some(v) if v > 0 => v as usize,
            _ => return Err("readlink of /proc/<pid>/root failed"),
        };
        let target = core::str::from_utf8(&buf[..n]).map_err(|_| "root link not utf-8")?;
        if target == "/" {
            Ok(())
        } else {
            Err("/proc/<pid>/root did not default to '/'")
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_pid_root_symlink_default);

// setpgid/getpgid interpret their pid AND pgid arguments in the CALLER's pid
// namespace (Linux find_task_by_vpid). `pgid_from_user` translates them to
// the TaskId the PGID_TABLE keys on; the container variant skipped the
// inner->outer hop and did `pid_to_task_raw(inner)` directly, so an
// in-namespace pgid resolved to whatever ROOT-namespace process owns the same
// small number. Job control (bash, `kill -TERM -$pgid`, systemd
// KillMode=control-group) all route through here.
//
// Exposed with a collision victim: a root-ns process registered at OUTER pid 2
// == the worker's INNER pid. The bug resolves the worker's inner pgid 2 to the
// victim; the fix resolves it to the worker.
#[cfg(feature = "container")]
fn smoke_abi_proc2_setpgid_resolves_in_caller_pid_ns() -> TestResult {
    with_setup(|| {
        const MANAGER_TASK: u64 = 0xB100;
        const MANAGER_PID: u64 = 0xB000;
        const WORKER_TASK: u64 = 0xB101;
        const WORKER_PID: u64 = 0xB001;
        const VICTIM_TASK: u64 = 0xB102;
        const VICTIM_PID: u64 = 2; // collides with the worker's INNER pid

        crate::pid_ns::__test_reset();
        let register = |task: u64, pid: u64| {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, pid);
            crate::handlers::register_task_to_pid(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
        };
        let result = (|| {
            register(MANAGER_TASK, MANAGER_PID);
            register(WORKER_TASK, WORKER_PID);
            register(VICTIM_TASK, VICTIM_PID);
            crate::pid_ns::unshare_pid_ns(MANAGER_TASK, MANAGER_PID);
            if crate::pid_ns::inherit_into_child(MANAGER_TASK, WORKER_TASK, WORKER_PID) != Some(2) {
                return Err("worker was not assigned inner pid 2");
            }
            // `inherit_into_child` models a fork, so publish the two rows a
            // real fork would: the parent link (keyed by the child's
            // ProcessId, per `parent_of_set` in sys_fork) and the inherited
            // session. setpgid needs both — Linux only lets a caller move
            // ITSELF or a CHILD, and only within its own session
            // (kernel/sys.c), so without them the call is correctly refused.
            crate::handlers::__test_parent_of_set(WORKER_PID, MANAGER_TASK);
            crate::handlers::sid_fork(MANAGER_TASK, WORKER_TASK);

            set_task(MANAGER_TASK);
            // setpgid(inner worker 2, inner pgid 2): make the worker its own
            // group leader, addressed entirely in the manager's namespace.
            if call(Syscall::Setpgid.raw(), a1(2, 2)) != Some(0) {
                return Err("setpgid(2, 2) did not succeed");
            }
            // getpgid(inner 2) must read back the worker's group as inner 2 —
            // NOT the victim's, and not 0.
            match call(Syscall::Getpgid.raw(), a0(2)) {
                Some(2) => Ok(()),
                Some(0) => Err(
                    "getpgid resolved the in-namespace pgid to a ROOT-namespace collision victim (setpgid keyed the wrong task) — inner->outer translation missing",
                ),
                Some(_) => Err("getpgid returned an unexpected pgid after setpgid"),
                None => Err("getpgid returned a non-Ok status"),
            }
        })();
        set_task(FAKE_TASK);
        crate::pid_ns::__test_reset();
        for t in [MANAGER_TASK, WORKER_TASK, VICTIM_TASK] {
            crate::task::release_task(t);
        }
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_setpgid_resolves_in_caller_pid_ns
);

// kill(-pgid) resolves the process group in the CALLER's pid namespace
// (Linux find_vpid(-pid)). The kill(2) handler's pid < -1 arm passed the raw
// in-namespace pgid straight to deliver_signal_to_pgrp, which compares
// against TaskId-space group ids — so a container's `kill -TERM -$pgid`
// (bash job control, systemd KillMode=control-group) signalled whatever
// ROOT-namespace group owned the same number, or nobody.
#[cfg(feature = "container")]
fn smoke_abi_proc2_kill_pgrp_resolves_in_caller_pid_ns() -> TestResult {
    const SIGUSR1: u64 = 10;
    with_setup(|| {
        const MANAGER_TASK: u64 = 0xB200;
        const MANAGER_PID: u64 = 0xB000;
        const WORKER_TASK: u64 = 0xB201;
        const WORKER_PID: u64 = 0xB001;
        const VICTIM_TASK: u64 = 0xB202;
        const VICTIM_PID: u64 = 2; // collides with the worker's INNER pid

        crate::pid_ns::__test_reset();
        let register = |task: u64, pid: u64| {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, pid);
            crate::handlers::register_task_to_pid(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
        };
        let result = (|| {
            register(MANAGER_TASK, MANAGER_PID);
            register(WORKER_TASK, WORKER_PID);
            register(VICTIM_TASK, VICTIM_PID);
            crate::pid_ns::unshare_pid_ns(MANAGER_TASK, MANAGER_PID);
            if crate::pid_ns::inherit_into_child(MANAGER_TASK, WORKER_TASK, WORKER_PID) != Some(2) {
                return Err("worker was not assigned inner pid 2");
            }
            // `inherit_into_child` models a fork; publish the two rows a real
            // fork would (parent link keyed by the child's ProcessId, plus the
            // inherited session) so setpgid's kernel/sys.c ladder — which only
            // permits moving SELF or a CHILD, and only within the caller's own
            // session — is satisfied.
            crate::handlers::__test_parent_of_set(WORKER_PID, MANAGER_TASK);
            crate::handlers::sid_fork(MANAGER_TASK, WORKER_TASK);
            set_task(MANAGER_TASK);
            // Put the worker in its own group (inner pgid 2).
            if call(Syscall::Setpgid.raw(), a1(2, 2)) != Some(0) {
                return Err("setpgid(2, 2) failed");
            }
            // Signal that group by its IN-NAMESPACE pgid.
            if call(Syscall::Kill.raw(), a1((-2i64) as u64, SIGUSR1)) != Some(0) {
                return Err("kill(-2, SIGUSR1) did not report success");
            }
            let worker_pending =
                crate::handlers::signal_pending_of(WORKER_TASK) & (1u64 << (SIGUSR1 - 1)) != 0;
            let victim_pending =
                crate::handlers::signal_pending_of(VICTIM_TASK) & (1u64 << (SIGUSR1 - 1)) != 0;
            if victim_pending {
                return Err("kill(-2) signalled the ROOT-namespace collision victim");
            }
            if !worker_pending {
                return Err(
                    "kill(-2) did not reach the worker's group — the in-namespace pgid was not translated",
                );
            }
            Ok(())
        })();
        set_task(FAKE_TASK);
        crate::pid_ns::__test_reset();
        for t in [MANAGER_TASK, WORKER_TASK, VICTIM_TASK] {
            crate::task::release_task(t);
        }
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_kill_pgrp_resolves_in_caller_pid_ns
);

// ptrace(2) interprets its target pid in the CALLER's pid namespace (Linux
// find_get_task_by_vpid). The handler used the raw arg1 as an OUTER/visible
// pid for every request, so a containerized tracer's PTRACE_ATTACH landed on
// whatever ROOT-namespace process owned the same number — a containment
// escape (ATTACH + POKEDATA is an arbitrary host-memory write). PTRACE_ATTACH
// raises SIGSTOP on the resolved target, which is the observable here.
#[cfg(feature = "container")]
fn smoke_abi_proc2_ptrace_attach_resolves_in_caller_pid_ns() -> TestResult {
    const PTRACE_ATTACH: u64 = 16;
    const SIGSTOP: u64 = 19;
    with_setup(|| {
        const MANAGER_TASK: u64 = 0xB300;
        const MANAGER_PID: u64 = 0xB000;
        const WORKER_TASK: u64 = 0xB301;
        const WORKER_PID: u64 = 0xB001;
        const VICTIM_TASK: u64 = 0xB302;
        const VICTIM_PID: u64 = 2; // collides with the worker's INNER pid

        crate::pid_ns::__test_reset();
        crate::ptrace::ptrace_init();
        let register = |task: u64, pid: u64| {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, pid);
            crate::handlers::register_task_to_pid(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
        };
        let result = (|| {
            register(MANAGER_TASK, MANAGER_PID);
            register(WORKER_TASK, WORKER_PID);
            register(VICTIM_TASK, VICTIM_PID);
            crate::pid_ns::unshare_pid_ns(MANAGER_TASK, MANAGER_PID);
            if crate::pid_ns::inherit_into_child(MANAGER_TASK, WORKER_TASK, WORKER_PID) != Some(2) {
                return Err("worker was not assigned inner pid 2");
            }
            set_task(MANAGER_TASK);
            // ATTACH to the worker by its IN-NAMESPACE pid (2).
            if call(Syscall::Ptrace.raw(), a3(PTRACE_ATTACH, 2, 0, 0)) != Some(0) {
                return Err("ptrace(ATTACH, inner 2) did not return 0");
            }
            let worker_stopped =
                crate::handlers::signal_pending_of(WORKER_TASK) & (1u64 << (SIGSTOP - 1)) != 0;
            let victim_stopped =
                crate::handlers::signal_pending_of(VICTIM_TASK) & (1u64 << (SIGSTOP - 1)) != 0;
            if victim_stopped {
                return Err("ptrace ATTACH stopped the ROOT-namespace collision victim — containment escape");
            }
            if !worker_stopped {
                return Err("ptrace ATTACH did not reach the worker — the in-namespace pid was not translated");
            }
            Ok(())
        })();
        set_task(FAKE_TASK);
        crate::pid_ns::__test_reset();
        crate::ptrace::ptrace_init();
        for t in [MANAGER_TASK, WORKER_TASK, VICTIM_TASK] {
            crate::task::release_task(t);
        }
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_attach_resolves_in_caller_pid_ns
);

// process_vm_readv/writev interpret their target pid in the CALLER's pid
// namespace (Linux find_get_task_by_vpid, mm/process_vm_access.c). The
// handler used the raw pid, so a foreign inner pid resolved to whatever
// root-namespace task owned the same number — a host address-space identity
// oracle. The translation now runs BEFORE the address-space check, so an
// inner pid not bound in the caller's namespace is ESRCH up front rather than
// falling through to the AS resolution.
#[cfg(feature = "container")]
fn smoke_abi_proc2_process_vm_rejects_unmapped_inner_pid() -> TestResult {
    with_setup(|| {
        const MANAGER_TASK: u64 = 0xB400;
        const MANAGER_PID: u64 = 0xB000;

        crate::pid_ns::__test_reset();
        crate::task::release_task(MANAGER_TASK);
        let _ = crate::task::Task::new_registered(MANAGER_TASK, MANAGER_PID);
        crate::handlers::register_task_to_pid(MANAGER_TASK, MANAGER_PID);
        crate::handlers::register_pid_task_mapping(MANAGER_PID, MANAGER_TASK);
        crate::pid_ns::unshare_pid_ns(MANAGER_TASK, MANAGER_PID);
        set_task(MANAGER_TASK);

        // Inner pid 999 is not bound in the manager's namespace. Both iovecs
        // are non-empty: with nothing to copy Linux returns 0 before it ever
        // looks the task up (mm/process_vm_access.c:276, :182).
        let mut byte = [0u8; 1];
        let iov = [byte.as_mut_ptr() as u64, 1u64];
        let r = call_raw(
            Syscall::ProcessVmReadv.raw(),
            SyscallArgs {
                arg0: 999,
                arg1: iov.as_ptr() as u64,
                arg2: 1,
                arg3: iov.as_ptr() as u64,
                arg4: 1,
                arg5: 0,
            },
        );
        set_task(FAKE_TASK);
        crate::pid_ns::__test_reset();
        crate::task::release_task(MANAGER_TASK);
        match r.value as i64 {
            -3 => Ok(()), // ESRCH — translation rejected the unmapped inner pid
            -14 => Err(
                "process_vm reached the address-space check for an unmapped inner pid — the pid was not translated",
            ),
            _ => Err("process_vm returned an unexpected status for an unmapped inner pid"),
        }
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_process_vm_rejects_unmapped_inner_pid
);

// kill(-1) broadcasts to every process the caller may signal EXCEPT init and
// itself — and Linux uses task_pid_vnr (0 for tasks invisible in the caller's
// pid namespace), so a namespaced caller signals only processes in its own
// namespace. The handler iterated the global pid table, so a containerized
// kill(-1) would have signalled the entire host.
#[cfg(feature = "container")]
fn smoke_abi_proc2_kill_broadcast_respects_pid_ns_visibility() -> TestResult {
    const SIGUSR1: u64 = 10;
    with_setup(|| {
        const MANAGER_TASK: u64 = 0xB500;
        const MANAGER_PID: u64 = 0xB000;
        const WORKER_TASK: u64 = 0xB501;
        const WORKER_PID: u64 = 0xB001;
        const OUTSIDER_TASK: u64 = 0xB502; // root-ns, NOT in the manager's ns
        const OUTSIDER_PID: u64 = 0xB0F2;

        crate::pid_ns::__test_reset();
        let register = |task: u64, pid: u64| {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, pid);
            crate::handlers::register_task_to_pid(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
        };
        let result = (|| {
            register(MANAGER_TASK, MANAGER_PID);
            register(WORKER_TASK, WORKER_PID);
            register(OUTSIDER_TASK, OUTSIDER_PID);
            crate::pid_ns::unshare_pid_ns(MANAGER_TASK, MANAGER_PID);
            if crate::pid_ns::inherit_into_child(MANAGER_TASK, WORKER_TASK, WORKER_PID) != Some(2) {
                return Err("worker was not assigned inner pid 2");
            }
            // OUTSIDER deliberately NOT inherited: invisible in the manager's ns.

            set_task(MANAGER_TASK);
            if call(Syscall::Kill.raw(), a1((-1i64) as u64, SIGUSR1)) != Some(0) {
                return Err("kill(-1, SIGUSR1) did not report success");
            }
            let worker =
                crate::handlers::signal_pending_of(WORKER_TASK) & (1u64 << (SIGUSR1 - 1)) != 0;
            let outsider =
                crate::handlers::signal_pending_of(OUTSIDER_TASK) & (1u64 << (SIGUSR1 - 1)) != 0;
            if outsider {
                return Err("kill(-1) signalled a process OUTSIDE the caller's pid namespace — host broadcast");
            }
            if !worker {
                return Err("kill(-1) did not reach a process inside the caller's namespace");
            }
            Ok(())
        })();
        set_task(FAKE_TASK);
        crate::pid_ns::__test_reset();
        for t in [MANAGER_TASK, WORKER_TASK, OUTSIDER_TASK] {
            crate::task::release_task(t);
        }
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_kill_broadcast_respects_pid_ns_visibility
);

// ── ptrace(2) — the errno dialect ─────────────────────────────────
//
// `kernel/ptrace.c::SYSCALL_DEFINE4(ptrace)` fixes the order in which
// ptrace's errors are decided:
//
//     child = find_get_task_by_vpid(pid);
//     if (!child) { ret = -ESRCH; goto out; }
//     if (request == PTRACE_ATTACH || request == PTRACE_SEIZE) {
//             ret = ptrace_attach(child, request, addr, data);
//             goto out_put_task_struct;
//     }
//     ret = ptrace_check_attach(child, request == PTRACE_KILL ||
//                               request == PTRACE_INTERRUPT);
//     if (ret < 0) goto out_put_task_struct;
//     ret = arch_ptrace(child, request, addr, data);
//
// so "not my tracee" (ESRCH, from ptrace_check_attach) outranks every
// per-request error, and inside arch_ptrace/ptrace_request the failure
// errno is EIO — `int ret = -EIO;` — not EINVAL. EPERM is left to
// ptrace_attach/ptrace_traceme alone.
//
// Every arm below used to answer with the bare -1 sentinel (= EPERM) or
// with ENOSYS.

const PTRACE_PEEKDATA: u64 = 2;
const PTRACE_PEEKUSER: u64 = 3;
const PTRACE_POKEUSER: u64 = 6;
const PTRACE_CONT: u64 = 7;
const PTRACE_KILL_REQ: u64 = 8;
const PTRACE_GETREGS: u64 = 12;
const PTRACE_ATTACH_REQ: u64 = 16;
const PTRACE_DETACH: u64 = 17;
const PTRACE_SETOPTIONS: u64 = 0x4200;
const PTRACE_GETREGSET: u64 = 0x4204;
const PTRACE_O_TRACESYSGOOD: u64 = 1;
const NT_PRSTATUS: u64 = 1;
#[cfg(target_arch = "x86_64")]
const NT_PRFPREG: u64 = 2;

/// A registered task FAKE_TASK can legitimately trace. Distinct from the
/// pid-namespace fixtures above so the two never collide.
const TRACEE_PID: u64 = 0xB500;

/// Reset the ptrace registry, register [`TRACEE_PID`] as a real task and
/// make FAKE_TASK its tracer through an actual PTRACE_ATTACH, so the
/// tests below start from the state `ptrace_check_attach` accepts.
fn ptrace_fixture() -> Result<(), &'static str> {
    crate::ptrace::ptrace_init();
    crate::task::release_task(TRACEE_PID);
    let _ = crate::task::Task::new_registered(TRACEE_PID, TRACEE_PID);
    crate::handlers::register_task_to_pid(TRACEE_PID, TRACEE_PID);
    crate::handlers::register_pid_task_mapping(TRACEE_PID, TRACEE_PID);
    match call(
        Syscall::Ptrace.raw(),
        a3(PTRACE_ATTACH_REQ, TRACEE_PID, 0, 0),
    ) {
        Some(0) if crate::ptrace::__test_tracee_count() == 1 => {
            // ABI tests do not run the synthetic tracee through the signal
            // delivery path. Make the fixture match the post-SIGSTOP state a
            // real PTRACE_ATTACH reaches before non-KILL ptrace requests.
            crate::ptrace::__test_set_tracee_stopped(TRACEE_PID, true);
            Ok(())
        }
        Some(0) => Err("ptrace fixture: active-tracee count did not advance"),
        _ => Err("ptrace fixture: PTRACE_ATTACH did not succeed"),
    }
}

fn ptrace_fixture_teardown() {
    crate::ptrace::ptrace_init();
    crate::task::release_task(TRACEE_PID);
}

fn smoke_abi_proc2_ptrace_tracer_exit_retires_active_count() -> TestResult {
    with_setup(|| {
        let result = (|| {
            ptrace_fixture()?;
            crate::ptrace::release_process(FAKE_TASK);
            if crate::ptrace::__test_tracee_count() != 0 {
                return Err("tracer exit did not retire the active-tracee count");
            }
            if crate::ptrace::is_task_traced(TRACEE_PID) {
                return Err("tracer exit left its tracee attached");
            }
            Ok(())
        })();
        ptrace_fixture_teardown();
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_tracer_exit_retires_active_count
);

// A request aimed at a process the caller does not trace is ESRCH for
// EVERY request, because ptrace_check_attach runs before arch_ptrace.
fn smoke_abi_proc2_ptrace_not_tracer_is_esrch() -> TestResult {
    with_setup(|| {
        crate::ptrace::ptrace_init();
        // 0xB5FF is a pid nobody traces. Linux: child->ptrace is 0, so
        // ptrace_check_attach returns -ESRCH and arch_ptrace is never
        // reached. EPERM (the old -1) makes strace/gdb report a fatal
        // "Operation not permitted" instead of reaping a tracee that
        // raced them to exit.
        const STRANGER: u64 = 0xB5FF;
        for (req, what) in [
            (PTRACE_PEEKDATA, "PEEKDATA"),
            (PTRACE_GETREGS, "GETREGS"),
            (PTRACE_SETOPTIONS, "SETOPTIONS"),
            (PTRACE_CONT, "CONT"),
            (PTRACE_DETACH, "DETACH"),
            (PTRACE_PEEKUSER, "PEEKUSER"),
            (PTRACE_POKEUSER, "POKEUSER"),
            (PTRACE_GETREGSET, "GETREGSET"),
            (PTRACE_KILL_REQ, "KILL"),
        ] {
            let _ = what;
            if call(Syscall::Ptrace.raw(), a3(req, STRANGER, 0, 0)) != Some(ESRCH) {
                return Err("ptrace on a process the caller does not trace must be -ESRCH");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_ptrace_not_tracer_is_esrch);

// PTRACE_ATTACH is one of the two requests that really do report EPERM,
// and the pid lookup still precedes it.
fn smoke_abi_proc2_ptrace_attach_self_is_eperm() -> TestResult {
    with_setup(|| {
        crate::ptrace::ptrace_init();
        // `kernel/ptrace.c::ptrace_attach`:
        //     if (same_thread_group(task, current))
        //             return -EPERM;
        // Tracing yourself is forbidden, not malformed — this arm used to
        // return EINVAL, which a self-trace probe reads as "I built the
        // request wrong" rather than "not allowed".
        if call(
            Syscall::Ptrace.raw(),
            a3(PTRACE_ATTACH_REQ, FAKE_TASK, 0, 0),
        ) != Some(EPERM)
        {
            return Err("PTRACE_ATTACH of self must be -EPERM");
        }
        // ORDER: `find_get_task_by_vpid` runs before ptrace_attach, so a
        // pid that does not exist is ESRCH even though it is also not
        // attachable.
        if call(Syscall::Ptrace.raw(), a3(PTRACE_ATTACH_REQ, 0xB5FE, 0, 0)) != Some(ESRCH) {
            return Err("PTRACE_ATTACH of a nonexistent pid must be -ESRCH");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_ptrace_attach_self_is_eperm);

// An unrecognised request is EIO (ptrace_request's `int ret = -EIO;`),
// but only once check_attach has been satisfied.
fn smoke_abi_proc2_ptrace_unknown_request_is_eio() -> TestResult {
    with_setup(|| {
        let result = (|| {
            ptrace_fixture()?;
            // Not a ptrace request code at all. Linux falls through
            // arch_ptrace → ptrace_request → `default: break;` with ret
            // still -EIO. ENOSYS (the old answer) reads as "ptrace(2) is
            // not implemented", which makes a tracer probing for an
            // optional request disable tracing altogether.
            if call(Syscall::Ptrace.raw(), a3(0x7777, TRACEE_PID, 0, 0)) != Some(EIO) {
                return Err("an unknown ptrace request on a real tracee must be -EIO");
            }
            // ORDER: the same unknown request aimed at a process we do
            // NOT trace is ESRCH — check_attach wins over EIO.
            if call(Syscall::Ptrace.raw(), a3(0x7777, 0xB5FF, 0, 0)) != Some(ESRCH) {
                return Err("an unknown ptrace request on a stranger must be -ESRCH, not -EIO");
            }
            Ok(())
        })();
        ptrace_fixture_teardown();
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_ptrace_unknown_request_is_eio);

// PTRACE_SETOPTIONS validates the option bitset; silently storing
// unknown bits told a feature probe the option was supported.
fn smoke_abi_proc2_ptrace_setoptions_rejects_unknown_bits() -> TestResult {
    with_setup(|| {
        let result = (|| {
            ptrace_fixture()?;
            // Positive path first, so a later tightening cannot quietly
            // turn the one option NARF implements into an error.
            if call(
                Syscall::Ptrace.raw(),
                a3(PTRACE_SETOPTIONS, TRACEE_PID, 0, PTRACE_O_TRACESYSGOOD),
            ) != Some(0)
            {
                return Err("PTRACE_SETOPTIONS(PTRACE_O_TRACESYSGOOD) must succeed");
            }
            // PTRACE_O_EXITKILL (1<<20) is inside PTRACE_O_MASK, so Linux
            // accepts it even though nothing acts on it here.
            if call(
                Syscall::Ptrace.raw(),
                a3(PTRACE_SETOPTIONS, TRACEE_PID, 0, 1 << 20),
            ) != Some(0)
            {
                return Err("PTRACE_SETOPTIONS(PTRACE_O_EXITKILL) must be accepted");
            }
            // `kernel/ptrace.c::check_ptrace_options`:
            //     if (data & ~(unsigned long)PTRACE_O_MASK)
            //             return -EINVAL;
            // Bit 30 is outside PTRACE_O_MASK.
            if call(
                Syscall::Ptrace.raw(),
                a3(PTRACE_SETOPTIONS, TRACEE_PID, 0, 1 << 30),
            ) != Some(EINVAL)
            {
                return Err("PTRACE_SETOPTIONS with an unknown option bit must be -EINVAL");
            }
            Ok(())
        })();
        ptrace_fixture_teardown();
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_setoptions_rejects_unknown_bits
);

// PTRACE_CONT's `data` is the signal to deliver on resume;
// ptrace_resume rejects an invalid one with EIO *before* waking the
// tracee, so the tracer must be able to tell the resume did not happen.
fn smoke_abi_proc2_ptrace_cont_bad_signal_is_eio() -> TestResult {
    with_setup(|| {
        let result = (|| {
            ptrace_fixture()?;
            // `kernel/ptrace.c::ptrace_resume`:
            //     if (!valid_signal(data))
            //             return -EIO;
            // valid_signal() is `sig <= _NSIG`, and _NSIG is 64.
            if call(Syscall::Ptrace.raw(), a3(PTRACE_CONT, TRACEE_PID, 0, 65)) != Some(EIO) {
                return Err("PTRACE_CONT with signal 65 must be -EIO");
            }
            // Positive paths: 0 (deliver nothing) and the _NSIG boundary.
            if call(Syscall::Ptrace.raw(), a3(PTRACE_CONT, TRACEE_PID, 0, 0)) != Some(0) {
                return Err("PTRACE_CONT with no signal must succeed");
            }
            // The successful resume left the stop; `ptrace_check_attach`
            // rejects a running tracee with -ESRCH, so re-enter the stop
            // before exercising the boundary.
            crate::ptrace::__test_set_tracee_stopped(TRACEE_PID, true);
            if call(Syscall::Ptrace.raw(), a3(PTRACE_CONT, TRACEE_PID, 0, 64)) != Some(0) {
                return Err("PTRACE_CONT with signal 64 (_NSIG) must succeed");
            }
            Ok(())
        })();
        ptrace_fixture_teardown();
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_ptrace_cont_bad_signal_is_eio);

// PTRACE_DETACH's signal argument is `unsigned int` in
// `ptrace_detach(struct task_struct *child, unsigned int data)` — the
// WIDTH is observable, because only the low 32 bits are validated.
fn smoke_abi_proc2_ptrace_detach_signal_width_and_eio() -> TestResult {
    with_setup(|| {
        let result = (|| {
            ptrace_fixture()?;
            // Invalid signal → EIO, and the tracee stays attached.
            if call(Syscall::Ptrace.raw(), a3(PTRACE_DETACH, TRACEE_PID, 0, 65)) != Some(EIO) {
                return Err("PTRACE_DETACH with signal 65 must be -EIO");
            }
            // 0x1_0000_0000 truncates to 0 through the `unsigned int`
            // parameter, so Linux detaches with "no signal" rather than
            // failing. Validating the full 64-bit register would reject
            // it — a divergence a 32-bit-ish caller would hit.
            if call(
                Syscall::Ptrace.raw(),
                a3(PTRACE_DETACH, TRACEE_PID, 0, 1u64 << 32),
            ) != Some(0)
            {
                return Err("PTRACE_DETACH must truncate its signal argument to 32 bits");
            }
            if crate::ptrace::__test_tracee_count() != 0 {
                return Err("PTRACE_DETACH did not retire the active-tracee count");
            }
            // Detached: the relationship is gone, so a second DETACH is
            // ESRCH (check_attach), not EPERM.
            if call(Syscall::Ptrace.raw(), a3(PTRACE_DETACH, TRACEE_PID, 0, 0)) != Some(ESRCH) {
                return Err("PTRACE_DETACH of an already-detached tracee must be -ESRCH");
            }
            Ok(())
        })();
        ptrace_fixture_teardown();
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_detach_signal_width_and_eio
);

// PEEKUSER/POKEUSER take a USER-area byte OFFSET, not a pointer, so a
// bad one is EIO, not EFAULT — and arch_ptrace checks it before it
// touches the tracee's saved registers.
fn smoke_abi_proc2_ptrace_peekuser_offset_is_eio() -> TestResult {
    with_setup(|| {
        let result = (|| {
            ptrace_fixture()?;
            // `arch/x86/kernel/ptrace.c::arch_ptrace`, PTRACE_PEEKUSR:
            //     ret = -EIO;
            //     if ((addr & (sizeof(data) - 1)) ||
            //         addr >= sizeof(struct user))
            //             break;
            // Misaligned offset.
            if call(Syscall::Ptrace.raw(), a3(PTRACE_PEEKUSER, TRACEE_PID, 4, 0)) != Some(EIO) {
                return Err("PTRACE_PEEKUSER at a misaligned offset must be -EIO");
            }
            // Offset past the end of the USER area.
            if call(
                Syscall::Ptrace.raw(),
                a3(PTRACE_PEEKUSER, TRACEE_PID, 8192, 0),
            ) != Some(EIO)
            {
                return Err("PTRACE_PEEKUSER past the USER area must be -EIO");
            }
            if call(Syscall::Ptrace.raw(), a3(PTRACE_POKEUSER, TRACEE_PID, 4, 0)) != Some(EIO) {
                return Err("PTRACE_POKEUSER at a misaligned offset must be -EIO");
            }
            // Positive path, x86: offset 0 is a register (r15), so POKE then
            // PEEK must round-trip. The system call stores the word at `data`;
            // only the C library's wrapper returns it.
            #[cfg(target_arch = "x86_64")]
            {
                if call(
                    Syscall::Ptrace.raw(),
                    a3(PTRACE_POKEUSER, TRACEE_PID, 0, 0x1234),
                ) != Some(0)
                {
                    return Err("PTRACE_POKEUSER at offset 0 must succeed");
                }
                let mut word = 0u64;
                if call(
                    Syscall::Ptrace.raw(),
                    a3(PTRACE_PEEKUSER, TRACEE_PID, 0, &raw mut word as u64),
                ) != Some(0)
                    || word != 0x1234
                {
                    return Err("PTRACE_PEEKUSER did not read back the poked register");
                }
            }
            // arm64's `arch_ptrace` has neither request for a 64-bit tracer.
            #[cfg(target_arch = "aarch64")]
            for request in [PTRACE_PEEKUSER, PTRACE_POKEUSER] {
                if call(Syscall::Ptrace.raw(), a3(request, TRACEE_PID, 0, 0)) != Some(EIO) {
                    return Err("arm64 has no PTRACE_PEEKUSER and no PTRACE_POKEUSER");
                }
            }
            Ok(())
        })();
        ptrace_fixture_teardown();
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_ptrace_peekuser_offset_is_eio);

// PTRACE_GETREGSET reads the caller's iovec BEFORE it validates the
// regset id, and the id itself is only 32 bits wide.
fn smoke_abi_proc2_ptrace_getregset_fault_beats_bad_regset() -> TestResult {
    with_setup(|| {
        let result = (|| {
            ptrace_fixture()?;
            // `kernel/ptrace.c::ptrace_request`, PTRACE_GETREGSET:
            //     if (!access_ok(uiov, sizeof(*uiov)))  return -EFAULT;
            //     if (__get_user(kiov.iov_base, ...) ||
            //         __get_user(kiov.iov_len, ...))    return -EFAULT;
            //     ret = ptrace_regset(child, request, addr, &kiov);
            // ORDER: a NULL iovec faults first, even though the regset id
            // (0x999) is also bogus. Checking the id first reported EINVAL
            // and hid the caller's bad pointer.
            if call(
                Syscall::Ptrace.raw(),
                a3(PTRACE_GETREGSET, TRACEE_PID, 0x999, 0),
            ) != Some(EFAULT)
            {
                return Err("PTRACE_GETREGSET with a NULL iovec must be -EFAULT, not -EINVAL");
            }
            // With a readable iovec the bogus regset id is EINVAL
            // (`ptrace_regset`: `if (!regset || ...) return -EINVAL;`).
            let mut regs = [0u8; 512];
            let mut iov = [regs.as_mut_ptr() as u64, regs.len() as u64];
            if call(
                Syscall::Ptrace.raw(),
                a3(PTRACE_GETREGSET, TRACEE_PID, 0x999, iov.as_mut_ptr() as u64),
            ) != Some(EINVAL)
            {
                return Err("PTRACE_GETREGSET with an unknown regset id must be -EINVAL");
            }
            // WIDTH: `ptrace_regset(..., unsigned int type, ...)` only
            // looks at the low 32 bits, so NT_PRSTATUS with junk in the
            // high half still resolves — and this is the positive path.
            if call(
                Syscall::Ptrace.raw(),
                a3(
                    PTRACE_GETREGSET,
                    TRACEE_PID,
                    (1u64 << 32) | NT_PRSTATUS,
                    iov.as_mut_ptr() as u64,
                ),
            ) != Some(0)
            {
                return Err("PTRACE_GETREGSET must take the regset id as 32 bits wide");
            }
            Ok(())
        })();
        ptrace_fixture_teardown();
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_getregset_fault_beats_bad_regset
);

// Crashpad obtains the legacy x86 FPU image after its general-register
// snapshot. It only needs the standard FXSAVE-shaped 512-byte prefix, not the
// optional XSAVE extensions, so that is the exact contract this regression
// test fixes.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_proc2_ptrace_getregset_returns_legacy_fpu_image() -> TestResult {
    with_setup(|| {
        let result = (|| {
            ptrace_fixture()?;
            let mut fpregs = [0u8; 512];
            let mut iov = [fpregs.as_mut_ptr() as u64, fpregs.len() as u64];
            if call(
                Syscall::Ptrace.raw(),
                a3(
                    PTRACE_GETREGSET,
                    TRACEE_PID,
                    (1u64 << 32) | NT_PRFPREG,
                    iov.as_mut_ptr() as u64,
                ),
            ) != Some(0)
            {
                return Err("PTRACE_GETREGSET(NT_PRFPREG) must succeed on x86_64");
            }
            if iov[1] != fpregs.len() as u64 {
                return Err("PTRACE_GETREGSET(NT_PRFPREG) returned the wrong regset size");
            }
            if fpregs[..2] != [0x7f, 0x03] || fpregs[24..28] != [0x80, 0x1f, 0, 0] {
                return Err("NT_PRFPREG did not return canonical FXSAVE control words");
            }
            Ok(())
        })();
        ptrace_fixture_teardown();
        result
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_getregset_returns_legacy_fpu_image
);

// PTRACE_KILL still runs ptrace_check_attach — `ignore_state` only
// waives the "must be stopped" half, not the "must be my tracee" half.
fn smoke_abi_proc2_ptrace_kill_requires_tracer() -> TestResult {
    with_setup(|| {
        let result = (|| {
            ptrace_fixture()?;
            // Positive path: our own tracee can be killed.
            if call(Syscall::Ptrace.raw(), a3(PTRACE_KILL_REQ, TRACEE_PID, 0, 0)) != Some(0) {
                return Err("PTRACE_KILL of our own tracee must succeed");
            }
            // A stranger's pid is ESRCH. This arm had no ownership check
            // at all and reported success, so ptrace(2) was a way to
            // SIGKILL any pid in the system.
            if call(Syscall::Ptrace.raw(), a3(PTRACE_KILL_REQ, 0xB5FF, 0, 0)) != Some(ESRCH) {
                return Err("PTRACE_KILL of a process we do not trace must be -ESRCH");
            }
            Ok(())
        })();
        ptrace_fixture_teardown();
        result
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_ptrace_kill_requires_tracer);

// ── prctl(2) — pointer arms are EFAULT, values are validated ──────
//
// `kernel/sys.c::SYSCALL_DEFINE5(prctl, int, option, unsigned long,
// arg2, ...)`. Every option that takes a user pointer reports a bad one
// through put_user/copy_to_user, i.e. EFAULT; the handler used to answer
// the bare -1 sentinel, which is EPERM.

fn smoke_abi_proc2_prctl_pointer_arms_are_efault() -> TestResult {
    with_setup(|| {
        const PR_GET_PDEATHSIG: u64 = 2;
        const PR_GET_CHILD_SUBREAPER: u64 = 37;
        const PR_SET_PDEATHSIG: u64 = 1;
        const PR_GET_TSC: u64 = 25;

        // `kernel/sys.c`: `error = put_user(me->pdeath_signal,
        // (int __user *)arg2);` — a NULL out pointer is EFAULT, not
        // EPERM. A caller that gets EPERM here concludes it may not read
        // its own parent-death signal and stops asking.
        for (op, what) in [
            (PR_GET_PDEATHSIG, "PR_GET_PDEATHSIG"),
            (PR_GET_CHILD_SUBREAPER, "PR_GET_CHILD_SUBREAPER"),
            // `arch/x86/kernel/process.c::get_tsc_mode` IS a put_user, so
            // Linux has no "no pointer given" shortcut: NULL is EFAULT.
            // This arm used to return 0 without writing anything, leaving
            // the caller to read its uninitialised variable as the answer.
            (PR_GET_TSC, "PR_GET_TSC"),
        ] {
            let _ = what;
            if call(Syscall::Prctl.raw(), a1(op, 0)) != Some(EFAULT) {
                return Err("a prctl GET with a NULL out pointer must return -EFAULT");
            }
        }

        // Positive paths: a real buffer round-trips and returns 0.
        let mut out = [0u8; 4];
        if call(Syscall::Prctl.raw(), a1(PR_SET_PDEATHSIG, 9)) != Some(0) {
            return Err("PR_SET_PDEATHSIG(SIGKILL) must succeed");
        }
        if call(
            Syscall::Prctl.raw(),
            a1(PR_GET_PDEATHSIG, out.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("PR_GET_PDEATHSIG with a real buffer must succeed");
        }
        if i32::from_ne_bytes(out) != 9 {
            return Err("PR_GET_PDEATHSIG did not read back the signal that was set");
        }
        if call(
            Syscall::Prctl.raw(),
            a1(PR_GET_TSC, out.as_mut_ptr() as u64),
        ) != Some(0)
        {
            return Err("PR_GET_TSC with a real buffer must succeed");
        }
        if i32::from_ne_bytes(out) != 1 {
            return Err("PR_GET_TSC must still report rdtsc enabled");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_prctl_pointer_arms_are_efault);

// `int option` — Linux dispatches on the low 32 bits of the option
// register. Matching the full 64-bit value sent an option with junk in
// its high half to the unknown-option arm.
fn smoke_abi_proc2_prctl_option_is_32_bits() -> TestResult {
    with_setup(|| {
        const PR_SET_DUMPABLE: u64 = 4;
        const PR_GET_DUMPABLE: u64 = 3;
        if call(Syscall::Prctl.raw(), a1((1u64 << 32) | PR_SET_DUMPABLE, 1)) != Some(0) {
            return Err("prctl must dispatch on the low 32 bits of its option (int option)");
        }
        if call(Syscall::Prctl.raw(), a0((1u64 << 32) | PR_GET_DUMPABLE)) != Some(1) {
            return Err("PR_GET_DUMPABLE with a wide option did not read back 1");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_prctl_option_is_32_bits);

// PR_GET/SET_TIMING and PR_GET_TID_ADDRESS were missing from the prctl
// switch, so both fell into the unknown-option EINVAL arm. Linux
// (`kernel/sys.c`): GET_TIMING reports PR_TIMING_STATISTICAL (0),
// SET_TIMING accepts only that value (PR_TIMING_TIMESTAMP is EINVAL),
// and GET_TID_ADDRESS put_user's `current->clear_child_tid` — the
// pointer set_tid_address armed, NULL when none — with EFAULT for a
// bad out pointer.
fn smoke_abi_proc2_prctl_timing_and_tid_address() -> TestResult {
    with_setup(|| {
        const PR_GET_TIMING: u64 = 13;
        const PR_SET_TIMING: u64 = 14;
        const PR_GET_TID_ADDRESS: u64 = 40;
        if call(Syscall::Prctl.raw(), a0(PR_GET_TIMING)) != Some(0) {
            return Err("PR_GET_TIMING must report PR_TIMING_STATISTICAL (0)");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_TIMING, 0)) != Some(0) {
            return Err("PR_SET_TIMING(PR_TIMING_STATISTICAL) must succeed");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_TIMING, 1)) != Some(EINVAL) {
            return Err("PR_SET_TIMING(PR_TIMING_TIMESTAMP) must be -EINVAL");
        }
        // Arm clear_child_tid, read it back through prctl, then disarm
        // before the stack slot goes away.
        let mut slot = [0u8; 8];
        let slot_ptr = slot.as_mut_ptr() as u64;
        let _ = call(Syscall::SetTidAddress.raw(), a0(slot_ptr));
        let mut out = [0xFFu8; 8];
        let got = call(
            Syscall::Prctl.raw(),
            a1(PR_GET_TID_ADDRESS, out.as_mut_ptr() as u64),
        );
        let _ = call(Syscall::SetTidAddress.raw(), a0(0));
        if got != Some(0) {
            return Err("PR_GET_TID_ADDRESS with a real buffer must succeed");
        }
        if u64::from_ne_bytes(out) != slot_ptr {
            return Err("PR_GET_TID_ADDRESS did not read back the armed clear_child_tid");
        }
        if call(Syscall::Prctl.raw(), a1(PR_GET_TID_ADDRESS, 0)) != Some(EFAULT) {
            return Err("PR_GET_TID_ADDRESS with a NULL out pointer must be -EFAULT");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_prctl_timing_and_tid_address);

// PR_SET_DUMPABLE only accepts SUID_DUMP_DISABLE (0) and SUID_DUMP_USER
// (1); SUID_DUMP_ROOT (2) is kernel-internal and prctl refuses it.
fn smoke_abi_proc2_prctl_dumpable_rejects_root_mode() -> TestResult {
    with_setup(|| {
        const PR_SET_DUMPABLE: u64 = 4;
        const PR_GET_DUMPABLE: u64 = 3;
        // `kernel/sys.c`:
        //     if (arg2 != SUID_DUMP_DISABLE && arg2 != SUID_DUMP_USER) {
        //             error = -EINVAL;
        //             break;
        //     }
        // Folding every non-zero value to "dumpable" told a caller asking
        // for the root-only dump mode that it had got it.
        if call(Syscall::Prctl.raw(), a1(PR_SET_DUMPABLE, 2)) != Some(EINVAL) {
            return Err("PR_SET_DUMPABLE(SUID_DUMP_ROOT) must be -EINVAL");
        }
        // Positive paths: both legal values still work and round-trip.
        if call(Syscall::Prctl.raw(), a1(PR_SET_DUMPABLE, 0)) != Some(0)
            || call(Syscall::Prctl.raw(), a0(PR_GET_DUMPABLE)) != Some(0)
        {
            return Err("PR_SET_DUMPABLE(0) must succeed and read back 0");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_DUMPABLE, 1)) != Some(0)
            || call(Syscall::Prctl.raw(), a0(PR_GET_DUMPABLE)) != Some(1)
        {
            return Err("PR_SET_DUMPABLE(1) must succeed and read back 1");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_prctl_dumpable_rejects_root_mode
);

// no_new_privs is one-way in Linux — there is deliberately no way to
// clear it, or a sandboxed child could re-enable setuid execs.
fn smoke_abi_proc2_prctl_no_new_privs_is_one_way() -> TestResult {
    with_setup(|| {
        const PR_SET_NO_NEW_PRIVS: u64 = 38;
        const PR_GET_NO_NEW_PRIVS: u64 = 39;
        // `kernel/sys.c`:
        //     if (arg2 != 1 || arg3 || arg4 || arg5)
        //             return -EINVAL;
        //     task_set_no_new_privs(current);
        if call(Syscall::Prctl.raw(), a1(PR_SET_NO_NEW_PRIVS, 1)) != Some(0) {
            return Err("PR_SET_NO_NEW_PRIVS(1) must succeed");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_NO_NEW_PRIVS, 0)) != Some(EINVAL) {
            return Err("PR_SET_NO_NEW_PRIVS(0) must be -EINVAL — the flag cannot be cleared");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_NO_NEW_PRIVS, 2)) != Some(EINVAL) {
            return Err("PR_SET_NO_NEW_PRIVS(2) must be -EINVAL — only 1 is accepted");
        }
        // The rejected clear must not have taken effect.
        if call(Syscall::Prctl.raw(), a0(PR_GET_NO_NEW_PRIVS)) != Some(1) {
            return Err("a rejected PR_SET_NO_NEW_PRIVS(0) still cleared the flag");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_prctl_no_new_privs_is_one_way);

// PR_SET_SECUREBITS is handled by the LSM hook, and its "unsupported
// bits" arm returns EPERM — one of the few prctl options where EPERM is
// the CORRECT answer rather than the sentinel.
fn smoke_abi_proc2_prctl_securebits_unsupported_bits_is_eperm() -> TestResult {
    with_setup(|| {
        const PR_SET_SECUREBITS: u64 = 28;
        const PR_GET_SECUREBITS: u64 = 27;
        // `security/commoncap.c::cap_task_prctl`, case PR_SET_SECUREBITS,
        // condition [3] "no setting of unsupported bits":
        //     || (arg2 & ~(SECURE_ALL_LOCKS | SECURE_ALL_BITS))
        //             return -EPERM;
        // SECURE_ALL_BITS is bits 0/2/4/6/8/10 and SECURE_ALL_LOCKS those
        // shifted left one, so the union is exactly 0xFFF. libcap reads
        // EINVAL as "this kernel predates that securebit" and EPERM as
        // "you lack CAP_SETPCAP"; the second is the truthful answer.
        if call(Syscall::Prctl.raw(), a1(PR_SET_SECUREBITS, 1 << 20)) != Some(EPERM) {
            return Err("PR_SET_SECUREBITS with bits outside the mask must be -EPERM");
        }
        // Positive path: an in-mask value is stored and reads back.
        if call(Syscall::Prctl.raw(), a1(PR_SET_SECUREBITS, 0x2F)) != Some(0) {
            return Err("PR_SET_SECUREBITS with in-mask bits must succeed");
        }
        if call(Syscall::Prctl.raw(), a0(PR_GET_SECUREBITS)) != Some(0x2F) {
            return Err("PR_GET_SECUREBITS did not read back the stored securebits");
        }
        // Leave the task as we found it for the rest of the group.
        let _ = call(Syscall::Prctl.raw(), a1(PR_SET_SECUREBITS, 0));
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_prctl_securebits_unsupported_bits_is_eperm
);

// PR_SET_TSC and PR_SET_SECCOMP both have closed value sets; accepting
// anything outside them is the silent kind of divergence, because the
// caller is told a mode it asked for is in force.
fn smoke_abi_proc2_prctl_closed_value_sets_are_einval() -> TestResult {
    with_setup(|| {
        const PR_SET_TSC: u64 = 26;
        const PR_GET_SECCOMP: u64 = 21;
        const PR_SET_SECCOMP: u64 = 22;
        // `arch/x86/kernel/process.c::set_tsc_mode`: PR_TSC_ENABLE (1) and
        // PR_TSC_SIGSEGV (2) only, `else return -EINVAL;`.
        if call(Syscall::Prctl.raw(), a1(PR_SET_TSC, 0)) != Some(EINVAL) {
            return Err("PR_SET_TSC(0) must be -EINVAL");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_TSC, 3)) != Some(EINVAL) {
            return Err("PR_SET_TSC(3) must be -EINVAL");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_TSC, 1)) != Some(0)
            || call(Syscall::Prctl.raw(), a1(PR_SET_TSC, 2)) != Some(0)
        {
            return Err("PR_SET_TSC must accept PR_TSC_ENABLE and PR_TSC_SIGSEGV");
        }
        // `kernel/seccomp.c::prctl_set_seccomp`: SECCOMP_MODE_STRICT (1)
        // and SECCOMP_MODE_FILTER (2) only, `default: return -EINVAL;`.
        // Mode 0 (DISABLED) is a state, not a request — there is no way
        // back out of seccomp.
        if call(Syscall::Prctl.raw(), a1(PR_SET_SECCOMP, 0)) != Some(EINVAL) {
            return Err("PR_SET_SECCOMP(SECCOMP_MODE_DISABLED) must be -EINVAL");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_SECCOMP, 3)) != Some(EINVAL) {
            return Err("PR_SET_SECCOMP(3) must be -EINVAL");
        }
        // `seccomp_set_mode_filter` copies the program in before anything
        // else (`seccomp_prepare_user_filter`): a NULL `sock_fprog` is
        // -EFAULT.
        if call(Syscall::Prctl.raw(), a2(PR_SET_SECCOMP, 2, 0)) != Some(EFAULT) {
            return Err("PR_SET_SECCOMP(FILTER, NULL) must be -EFAULT");
        }
        // Positive path: PR_GET_SECCOMP must report the mode actually
        // requested, not a folded stand-in. The program is one `RET ALLOW`.
        let mut insn = [0u8; 8];
        insn[0..2].copy_from_slice(&0x06u16.to_ne_bytes()); // BPF_RET | BPF_K
        insn[4..8].copy_from_slice(&0x7fff_0000u32.to_ne_bytes()); // SECCOMP_RET_ALLOW
        let mut fprog = [0u8; 16];
        fprog[0..2].copy_from_slice(&1u16.to_ne_bytes());
        fprog[8..16].copy_from_slice(&(insn.as_ptr() as u64).to_ne_bytes());
        if call(
            Syscall::Prctl.raw(),
            a2(PR_SET_SECCOMP, 2, fprog.as_ptr() as u64),
        ) != Some(0)
            || call(Syscall::Prctl.raw(), a0(PR_GET_SECCOMP)) != Some(2)
        {
            return Err("PR_SET_SECCOMP(FILTER) must be readable back as mode 2");
        }
        // `seccomp_may_assign_mode`: a filtered task cannot switch to strict
        // mode (`seccomp_set_mode_strict` keeps its `ret = -EINVAL`). Strict
        // mode's own positive path is the seccomp musl smoke: entering it
        // here would leave the fixture task strict.
        if call(Syscall::Prctl.raw(), a1(PR_SET_SECCOMP, 1)) != Some(EINVAL)
            || call(Syscall::Prctl.raw(), a0(PR_GET_SECCOMP)) != Some(2)
        {
            return Err("PR_SET_SECCOMP(STRICT) on a filtered task must be -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_prctl_closed_value_sets_are_einval
);

// PTRACE_TRACEME is the other place EPERM is the honest answer.
fn smoke_abi_proc2_ptrace_traceme_second_call_is_eperm() -> TestResult {
    with_setup(|| {
        crate::ptrace::ptrace_init();
        const PTRACE_TRACEME: u64 = 0;
        // TRACEME resolves the caller's parent, so give it one that lives: a
        // parent on its way out traces nobody.
        const PARENT: u64 = 0xB5FE;
        crate::task::release_task(PARENT);
        let _ = crate::task::Task::new_registered(PARENT, PARENT);
        crate::handlers::__test_inject_parent_of(FAKE_TASK, PARENT);
        let result = (|| {
            // Positive path.
            if call(Syscall::Ptrace.raw(), a0(PTRACE_TRACEME)) != Some(0) {
                return Err("PTRACE_TRACEME with a parent must succeed");
            }
            if crate::ptrace::__test_tracee_count() != 1 {
                return Err("PTRACE_TRACEME did not advance the active-tracee count");
            }
            // `kernel/ptrace.c::ptrace_traceme` opens with
            // `int ret = -EPERM;` and only `if (!current->ptrace)` clears
            // it — one tracer per process, and a second TRACEME is a
            // genuine permission failure rather than a sentinel.
            if call(Syscall::Ptrace.raw(), a0(PTRACE_TRACEME)) != Some(EPERM) {
                return Err("a second PTRACE_TRACEME must be -EPERM");
            }
            if crate::ptrace::__test_tracee_count() != 1 {
                return Err("failed PTRACE_TRACEME changed the active-tracee count");
            }
            Ok(())
        })();
        crate::ptrace::ptrace_init();
        crate::task::release_task(PARENT);
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_traceme_second_call_is_eperm
);

// `__ptrace_may_access` (`kernel/ptrace.c`). PTRACE_ATTACH used to check
// only that the pid existed, was not the caller, and was not already
// traced — nothing asked WHOSE process it was. ATTACH + POKEDATA is an
// arbitrary write into the target, so an unprivileged task could reach
// into a root one.

/// A task may not attach to a process belonging to another user.
///
/// All six id comparisons are required, which is what the second half
/// pins: a target that has dropped its EFFECTIVE uid to the caller's but
/// kept a privileged real or saved uid is one `setuid` away from being
/// root again, so matching only the effective pair would hand it over.
fn smoke_abi_proc2_ptrace_attach_requires_same_user() -> TestResult {
    const PTRACE_ATTACH: u64 = 16;
    with_setup(|| {
        const TRACER_TASK: u64 = 0xB400;
        const TRACER_PID: u64 = 0xB400;
        const TARGET_TASK: u64 = 0xB401;
        const TARGET_PID: u64 = 0xB401;
        crate::ptrace::ptrace_init();
        let register = |task: u64, pid: u64| {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, pid);
            crate::handlers::register_task_to_pid(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
        };
        let result = (|| {
            register(TRACER_TASK, TRACER_PID);
            register(TARGET_TASK, TARGET_PID);
            // Same uid, both unprivileged: permitted. The control — without
            // it a handler that refused everything would pass the rest.
            // Drop BOTH through the real syscall rather than writing the
            // id table: `setresuid` sets the saved uid too — which
            // `__ptrace_may_access` compares, so a fixture that leaves
            // `suid` at 0 fails the same-user test for the wrong reason —
            // and it runs `cap_emulate_setxuid` (`security/commoncap.c`),
            // which clears the capability sets. Without that the harness
            // task keeps `Caps::boot()`, `ptrace_has_cap` succeeds, and
            // every refusal below would be satisfied by the PRIVILEGED
            // route instead of the one under test.
            let drop_to = |task: u64, id: u64| -> Result<(), &'static str> {
                set_task(task);
                if call(Syscall::Setresgid.raw(), a2(id, id, id)) != Some(0) {
                    return Err("setresgid should succeed while privileged");
                }
                if call(Syscall::Setresuid.raw(), a2(id, id, id)) != Some(0) {
                    return Err("setresuid should succeed while privileged");
                }
                // Which made it private to root (`commit_creds`).
                crate::proc_task::set_dumpable(task, true);
                Ok(())
            };
            drop_to(TARGET_TASK, 1000)?;
            drop_to(TRACER_TASK, 1000)?;
            if call(Syscall::Ptrace.raw(), a3(PTRACE_ATTACH, TARGET_PID, 0, 0)) != Some(0) {
                return Err("a same-uid attach should be permitted");
            }
            // Detach so the one-tracer rule does not mask the next answer.
            const PTRACE_DETACH: u64 = 17;
            let _ = call(Syscall::Ptrace.raw(), a3(PTRACE_DETACH, TARGET_PID, 0, 0));

            // Different uid: refused. This is the escalation that was open —
            // ATTACH followed by POKEDATA is an arbitrary write into the
            // target, so an unprivileged task reaching a root one is a
            // direct privilege escalation.
            crate::handlers::__test_set_fsids(TARGET_TASK, 0, 0);
            if call(Syscall::Ptrace.raw(), a3(PTRACE_ATTACH, TARGET_PID, 0, 0)) != Some(EPERM) {
                return Err("attaching to another user's process must be -EPERM");
            }
            Ok(())
        })();
        crate::task::release_task(TRACER_TASK);
        crate::task::release_task(TARGET_TASK);
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_attach_requires_same_user
);

/// `PR_SET_DUMPABLE(0)` keeps a SAME-USER tracer out.
///
/// The `ok:` label in `__ptrace_may_access` is reached by either route, so
/// the dumpable gate applies even once the credential check has passed —
/// it is a separate question from "is this the same user". Without it the
/// flag was recorded and never consulted, and an ssh-agent or gpg-agent
/// that set it was still fully inspectable by any process of its own uid.
fn smoke_abi_proc2_ptrace_attach_honours_dumpable() -> TestResult {
    const PTRACE_ATTACH: u64 = 16;
    const PTRACE_DETACH: u64 = 17;
    const PR_SET_DUMPABLE: u64 = 4;
    with_setup(|| {
        const TRACER_TASK: u64 = 0xB410;
        const TRACER_PID: u64 = 0xB410;
        const AGENT_TASK: u64 = 0xB411;
        const AGENT_PID: u64 = 0xB411;
        crate::ptrace::ptrace_init();
        let register = |task: u64, pid: u64| {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, pid);
            crate::handlers::register_task_to_pid(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
        };
        let result = (|| {
            register(TRACER_TASK, TRACER_PID);
            register(AGENT_TASK, AGENT_PID);
            // As above: the real drop, so `suid` matches and the
            // capability sets are cleared.
            let drop_to = |task: u64, id: u64| -> Result<(), &'static str> {
                set_task(task);
                if call(Syscall::Setresgid.raw(), a2(id, id, id)) != Some(0) {
                    return Err("setresgid should succeed while privileged");
                }
                if call(Syscall::Setresuid.raw(), a2(id, id, id)) != Some(0) {
                    return Err("setresuid should succeed while privileged");
                }
                // Which made it private to root (`commit_creds`).
                crate::proc_task::set_dumpable(task, true);
                Ok(())
            };
            drop_to(AGENT_TASK, 1000)?;
            drop_to(TRACER_TASK, 1000)?;

            // Dumpable (the default): the same-uid attach is permitted.
            set_task(TRACER_TASK);
            if call(Syscall::Ptrace.raw(), a3(PTRACE_ATTACH, AGENT_PID, 0, 0)) != Some(0) {
                return Err("a dumpable same-uid target should be attachable");
            }
            let _ = call(Syscall::Ptrace.raw(), a3(PTRACE_DETACH, AGENT_PID, 0, 0));

            // The agent marks itself non-dumpable.
            set_task(AGENT_TASK);
            if call(Syscall::Prctl.raw(), a3(PR_SET_DUMPABLE, 0, 0, 0)) != Some(0) {
                return Err("PR_SET_DUMPABLE(0) should succeed");
            }
            // The same tracer, same uid, is now refused.
            set_task(TRACER_TASK);
            if call(Syscall::Ptrace.raw(), a3(PTRACE_ATTACH, AGENT_PID, 0, 0)) != Some(EPERM) {
                return Err("a non-dumpable target must refuse a same-uid tracer");
            }
            Ok(())
        })();
        crate::task::release_task(TRACER_TASK);
        crate::task::release_task(AGENT_TASK);
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_attach_honours_dumpable
);

/// Run `body` with two processes of user 1000, each without capabilities.
fn with_two_processes(
    body: impl FnOnce(u64, u64) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    const FIRST: u64 = 0xB420;
    const SECOND: u64 = 0xB421;
    for id in [FIRST, SECOND] {
        crate::task::release_task(id);
        let _ = crate::task::Task::new_registered(id, id);
        crate::handlers::register_task_to_pid(id, id);
        crate::handlers::register_pid_task_mapping(id, id);
        crate::handlers::__test_set_all_ids(id, 1000, 1000);
        crate::handlers::__test_set_caps(id, 0, 0);
    }
    crate::ptrace::ptrace_init();
    let result = body(FIRST, SECOND);
    crate::ptrace::ptrace_init();
    set_task(FAKE_TASK);
    for id in [FIRST, SECOND] {
        crate::task::release_task(id);
    }
    result
}

const NET_ADMIN: u64 = 1 << 12;
const SYS_ADMIN: u64 = 1 << 21;
const SYS_PTRACE: u64 = 1 << crate::handlers::CAP_SYS_PTRACE;

/// `cap_ptrace_access_check`: being the same user is not enough to trace a
/// process that has a capability the tracer does not have. PTRACE_ATTACH goes
/// by what the tracer is permitted, the /proc files by what is effective.
fn smoke_abi_proc2_ptrace_attach_compares_capabilities() -> TestResult {
    use crate::handlers::{ptrace_may_access_mode, PtraceCreds};
    const PTRACE_ATTACH: u64 = 16;
    with_setup(|| {
        // (permitted to the target; effective and permitted of the tracer; may
        // it attach, may it with PTRACE_MODE_FSCREDS)
        for (target_caps, effective, permitted, attach, fscreds) in [
            (0, 0, 0, true, true),
            (NET_ADMIN, 0, 0, false, false),
            (NET_ADMIN, NET_ADMIN, NET_ADMIN, true, true),
            (NET_ADMIN, 0, NET_ADMIN, true, false),
            (NET_ADMIN | SYS_ADMIN, NET_ADMIN, NET_ADMIN, false, false),
            (NET_ADMIN, SYS_PTRACE, SYS_PTRACE, true, true),
            (NET_ADMIN, 0, SYS_PTRACE, false, false),
        ] {
            with_two_processes(|tracer, target| {
                crate::handlers::__test_set_caps(target, 0, target_caps);
                crate::handlers::__test_set_caps(tracer, effective, permitted);
                if ptrace_may_access_mode(tracer, target, PtraceCreds::Fs) != fscreds {
                    return Err("PTRACE_MODE_FSCREDS did not go by the effective capabilities");
                }
                set_task(tracer);
                let ret = call(Syscall::Ptrace.raw(), a3(PTRACE_ATTACH, target, 0, 0));
                if ret != Some(if attach { 0 } else { EPERM }) {
                    return Err("PTRACE_ATTACH did not go by the permitted capabilities");
                }
                Ok(())
            })?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_attach_compares_capabilities
);

/// `cap_ptrace_traceme` asks the same about the parent, and `ptracer_cred` is
/// the credential of the child, which made the link.
fn smoke_abi_proc2_ptrace_traceme_compares_capabilities() -> TestResult {
    use crate::handlers::CapCred;
    const PTRACE_TRACEME: u64 = 0;
    with_setup(|| {
        for (child_caps, parent_caps, wanted) in [
            (0, 0, 0),
            (NET_ADMIN, 0, EPERM),
            (NET_ADMIN, NET_ADMIN, 0),
            (NET_ADMIN, SYS_PTRACE, 0),
        ] {
            with_two_processes(|parent, child| {
                crate::handlers::__test_set_caps(child, child_caps, child_caps);
                crate::handlers::__test_set_caps(parent, parent_caps, parent_caps);
                crate::handlers::__test_parent_of_set(child, parent);
                set_task(child);
                if call(Syscall::Ptrace.raw(), a0(PTRACE_TRACEME)) != Some(wanted) {
                    return Err("PTRACE_TRACEME did not compare the capabilities of the parent");
                }
                let kept = (wanted == 0).then(|| CapCred::of(child));
                if crate::ptrace::ptracer_cred_of(child) != kept {
                    return Err("PTRACE_TRACEME did not keep the credential of the child");
                }
                Ok(())
            })?;
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_traceme_compares_capabilities
);

/// Capabilities count in the user namespace they are held in. For a target that
/// is not dumpable, that is the one of its mm.
#[cfg(feature = "container")]
fn smoke_abi_proc2_ptrace_access_goes_by_the_user_namespace() -> TestResult {
    use crate::handlers::{ptrace_may_access_mode, PtraceCreds};
    use crate::namespaces::{global_user, UserNamespace, __test_setns_user};
    use crate::proc_task::{set_dumpable, set_mm_user_ns};
    with_setup(|| {
        with_two_processes(|tracer, target| {
            let inner = UserNamespace::new_child(global_user(), 4000);
            let may = || ptrace_may_access_mode(tracer, target, PtraceCreds::Real);
            crate::handlers::__test_set_caps(tracer, !0, !0);
            __test_setns_user(tracer, inner.clone());
            if may() {
                return Err("capabilities in a user namespace reached a process outside of it");
            }
            __test_setns_user(target, inner.clone());
            crate::handlers::__test_set_all_ids(target, 1001, 1001);
            if !may() {
                return Err("CAP_SYS_PTRACE did not reach another user of the same namespace");
            }
            set_dumpable(target, false);
            if may() {
                return Err("a private program of the outer namespace could be looked into");
            }
            set_mm_user_ns(target, inner);
            if !may() {
                return Err("a private program of the namespace itself was out of reach");
            }
            Ok(())
        })
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_ptrace_access_goes_by_the_user_namespace
);

/// exec resets dumpability in BOTH directions.
///
/// `begin_new_exec` (`/usr/src/linux/fs/exec.c:1205`) clears the flag when
/// the new image runs with credentials its invoker does not have, and sets
/// it otherwise. Clearing is what stops a set-uid program being inspected
/// by whoever launched it — `__ptrace_may_access`'s credential comparison
/// alone would not refuse them, because they still own the process.
///
/// The RESTORE is the half that is easy to forget: a process that called
/// `PR_SET_DUMPABLE(0)` and then execs an ordinary binary must become
/// dumpable again, or an unrelated program is un-debuggable because of
/// something its predecessor did.
///
/// Driven through `__test_bprm_fill_uid`, which calls the same
/// `exec_apply_credentials` the exec path does. Calling the dumpability
/// step directly — which is what this case did first — verified the
/// function and not the WIRING: removing the call from the exec path left
/// it passing. The two steps are one function now precisely so that cannot
/// happen.
fn smoke_abi_proc2_exec_resets_dumpable() -> TestResult {
    const OWNER: u32 = 4242;
    const CALLER: u32 = 1000;
    with_memfs("/dmp", "dmp", &[("plain", b"\x7fELF")], || {
        let task = FAKE_TASK;
        let path = "/dmp/plain";
        let cpath = b"/dmp/plain\0";

        // An ORDINARY image (no set-user-ID bit): euid stays == uid, so the
        // exec must leave the task dumpable even though it asked not to be.
        if call(Syscall::Chmod.raw(), a1(cpath.as_ptr() as u64, 0o755)) != Some(0) {
            return Err("chmod of the probe binary failed");
        }
        crate::handlers::__test_set_fsids(task, CALLER, CALLER);
        crate::handlers::__test_set_dumpable_for_test(task, false);
        let _ = crate::handlers::__test_bprm_fill_uid(task, path);
        if !crate::handlers::__test_dumpable(task) {
            crate::handlers::__test_uidgid_reset();
            return Err("exec of an ordinary image must restore dumpability");
        }

        // A SET-USER-ID image owned by someone else: euid moves away from
        // uid, so the exec must clear dumpability.
        //
        // Restage as root first: the exec above left the task as CALLER
        // with its effective capabilities cleared, and chown/chmod of a
        // file the caller does not own is EPERM (`setattr_prepare`).
        crate::handlers::__test_uidgid_reset();
        crate::handlers::__test_caps_reset();
        if call(
            Syscall::Chown.raw(),
            a2(cpath.as_ptr() as u64, OWNER as u64, OWNER as u64),
        ) != Some(0)
        {
            crate::handlers::__test_uidgid_reset();
            return Err("chown of the probe binary failed");
        }
        if call(Syscall::Chmod.raw(), a1(cpath.as_ptr() as u64, 0o4755)) != Some(0) {
            crate::handlers::__test_uidgid_reset();
            return Err("chmod +s of the probe binary failed");
        }
        crate::handlers::__test_set_fsids(task, CALLER, CALLER);
        let (euid, ..) = crate::handlers::__test_bprm_fill_uid(task, path);
        let dumpable = crate::handlers::__test_dumpable(task);
        crate::handlers::__test_uidgid_reset();
        if euid != OWNER {
            return Err("the fixture did not actually perform a set-user-ID transition");
        }
        if dumpable {
            return Err("exec of a set-user-ID image must clear dumpability");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_exec_resets_dumpable);

fn smoke_abi_proc2_prctl_name_faults() -> TestResult {
    with_setup(|| {
        const PR_SET_NAME: u64 = 15;
        const PR_GET_NAME: u64 = 16;
        const BAD_PTR: u64 = 0x0001_0000_0000_0000;

        // PR_SET_NAME: passing an unmapped or bad pointer must return -EFAULT,
        // matching Linux kernel/sys.c:
        //     if (strncpy_from_user(comm, (char __user *)arg2, sizeof(me->comm) - 1) < 0)
        //         return -EFAULT;
        if call(Syscall::Prctl.raw(), a1(PR_SET_NAME, BAD_PTR)) != Some(EFAULT) {
            return Err("PR_SET_NAME(BAD_PTR) must return -EFAULT");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_NAME, u64::MAX)) != Some(EFAULT) {
            return Err("PR_SET_NAME(u64::MAX) must return -EFAULT");
        }
        if call(Syscall::Prctl.raw(), a1(PR_SET_NAME, 0)) != Some(EFAULT) {
            return Err("PR_SET_NAME(0) must return -EFAULT");
        }

        // PR_GET_NAME: passing an unmapped or bad pointer must return -EFAULT,
        // matching Linux kernel/sys.c:
        //     if (copy_to_user((char __user *)arg2, comm, sizeof(comm)))
        //         return -EFAULT;
        if call(Syscall::Prctl.raw(), a1(PR_GET_NAME, BAD_PTR)) != Some(EFAULT) {
            return Err("PR_GET_NAME(BAD_PTR) must return -EFAULT");
        }
        if call(Syscall::Prctl.raw(), a1(PR_GET_NAME, u64::MAX)) != Some(EFAULT) {
            return Err("PR_GET_NAME(u64::MAX) must return -EFAULT");
        }
        if call(Syscall::Prctl.raw(), a1(PR_GET_NAME, 0)) != Some(EFAULT) {
            return Err("PR_GET_NAME(0) must return -EFAULT");
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_prctl_name_faults);

// ── /proc/self + /proc/thread-self from a NON-LEADER CLONE_THREAD thread ──
//
// Linux (fs/proc/self.c, fs/proc/thread_self.c) renders the magic links from
// `current` in the proc mount's pid namespace:
//
//     /proc/self        -> "%u"          task_tgid_nr_ns(current, ns)
//     /proc/thread-self -> "%u/task/%u"  tgid, task_pid_nr_ns(current, ns)
//
// and `/proc/<tgid>/maps` (fs/proc/task_mmu.c, proc_mem_open -> mm_access)
// walks the GROUP's mm no matter which thread reads it. glibc's
// `pthread_getattr_np` for the initial thread scans `/proc/self/maps` for the
// VMA holding `__libc_stack_end` and returns ENOENT when it is missing — with
// no failing syscall. These cases drive the real resolver (open/readlink/stat
// through a mounted ProcFs with the production procfs hooks) for a reader
// that is a sibling thread of the group leader, whose scheduler slot is NOT
// on a run queue — exactly the leader-running-on-another-CPU window.

pub(crate) const TG_GROUP: u64 = 0x7C10; // outer tgid (the leader's ProcessId)
pub(crate) const TG_LEADER_TASK: u64 = 0x7C11;
pub(crate) const TG_THREAD_TASK: u64 = 0x7C12;
pub(crate) const TG_THREAD_TID: u64 = 0x7C13; // outer Linux tid of the sibling thread
pub(crate) const TG_OTHER_TASK: u64 = 0x7C14; // an unrelated single-threaded process
pub(crate) const TG_OTHER_PID: u64 = 0x7C15;
pub(crate) const TG_REGION_LEN: u64 = 0x3000;

/// What the fixture built, in the READER's pid-namespace view.
pub(crate) struct TgView {
    pub(crate) base: alloc::string::String,
    /// The group's tgid as the group's own threads name it.
    pub(crate) pid: u64,
    /// The sibling thread's tid as the group's own threads name it.
    pub(crate) tid: u64,
    /// Start of a private anonymous VMA in the group's (shared) mm.
    pub(crate) region: u64,
}

fn tg_install_pidns_hooks() {
    narf_filesystem::procfs::install_proc_pidns_hooks(
        crate::handlers::proc_current_outer_pid,
        crate::handlers::proc_pid_resolve,
        crate::handlers::proc_pid_report,
        crate::handlers::proc_current_tid,
    );
}

/// Build a two-thread group (leader + one CLONE_THREAD sibling sharing one
/// mm) plus an unrelated process, wire the production procfs hooks, mount
/// ProcFs at a private base, run `body`, and undo all of it.
pub(crate) fn with_thread_group(
    namespaced: bool,
    body: impl FnOnce(&TgView) -> Result<(), &'static str>,
) -> TestResult {
    with_setup(|| {
        install_test_address_space()?;
        // The shared mm's VMA — the stand-in for the stack VMA glibc looks
        // for. mmap(NULL, len, PROT_READ|PROT_WRITE, MAP_PRIVATE|MAP_ANONYMOUS).
        let region = match call(
            Syscall::Mmap.raw(),
            SyscallArgs {
                arg0: 0,
                arg1: TG_REGION_LEN,
                arg2: 3,
                arg3: 0x22,
                arg4: u64::MAX,
                arg5: 0,
            },
        ) {
            Some(a) if a > 0 => a as u64,
            _ => return Err("fixture mmap failed"),
        };

        for (task, pid) in [(TG_LEADER_TASK, TG_GROUP), (TG_OTHER_TASK, TG_OTHER_PID)] {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
        }
        // CLONE_THREAD looks up the existing leader as it joins the group.
        crate::task::release_task(TG_THREAD_TASK);
        let _ = crate::task::Task::new_registered(TG_THREAD_TASK, TG_GROUP);
        crate::handlers::__test_register_thread(TG_THREAD_TID, TG_THREAD_TASK, TG_GROUP);
        crate::handlers::set_proc_comm(TG_LEADER_TASK, "tgleader");

        let pidns_prev = narf_filesystem::procfs::__test_pidns_hooks_snapshot();
        tg_install_pidns_hooks();
        let threads_prev = narf_filesystem::procfs::__test_thread_list_hook_snapshot();
        narf_filesystem::procfs::set_thread_list_hook(crate::handlers::proc_thread_list);

        let (pid, tid) = if namespaced {
            #[cfg(feature = "container")]
            {
                // The leader is pid 1 of a fresh namespace; its sibling thread
                // takes the next number there, as `prepare_clone` would.
                let ns = crate::pid_ns::unshare_pid_ns(TG_LEADER_TASK, TG_GROUP);
                let inner_tid = ns.bind_outer(TG_THREAD_TID);
                crate::pid_ns::set_ns(TG_THREAD_TASK, ns);
                (1, inner_tid)
            }
            #[cfg(not(feature = "container"))]
            {
                (TG_GROUP, TG_THREAD_TID)
            }
        } else {
            (TG_GROUP, TG_THREAD_TID)
        };

        let base = alloc::string::String::from(if namespaced {
            "/proc_tg_ns"
        } else {
            "/proc_tg_root"
        });
        let auth = bootstrap_mount_authority();
        let outcome = match registry().mount(&auth, &base, narf_filesystem::procfs::ProcFs) {
            Ok(handle) => {
                let view = TgView {
                    base: base.clone(),
                    pid,
                    tid,
                    region,
                };
                let r = body(&view);
                let _ = registry().unmount(&handle, &base);
                r
            }
            Err(_) => Err("procfs mount failed"),
        };

        set_task(FAKE_TASK);
        narf_filesystem::procfs::__test_thread_list_hook_restore(threads_prev);
        narf_filesystem::procfs::__test_pidns_hooks_restore(pidns_prev);
        crate::handlers::__test_forget_thread(TG_THREAD_TASK);
        crate::handlers::__test_forget_task_pid(TG_LEADER_TASK);
        crate::handlers::__test_forget_task_pid(TG_OTHER_TASK);
        for task in [TG_LEADER_TASK, TG_THREAD_TASK, TG_OTHER_TASK] {
            crate::task::release_task(task);
        }
        outcome
    })
}

/// Exercise the two directory walks used by htop, including the reader's PID
/// namespace, and retain their nodes across a credential change and TID reuse.
fn check_htop_io_paths(namespaced: bool) -> TestResult {
    use alloc::string::ToString;
    use narf_filesystem::procfs::{self, ProcFs};
    use narf_filesystem::{FileOps, FsError, FsInstance};
    fn expect(file: &dyn FileOps, r: u64, w: u64, cancelled: u64) -> Result<(), &'static str> {
        let mut buf = [0; 256];
        let n = crate::handlers::poll_blocking(file.read(0, &mut buf))
            .and_then(Result::ok)
            .ok_or("proc I/O read failed")?;
        let s = alloc::format!(
            "rchar: {r}\nwchar: {w}\nsyscr: {}\nsyscw: {}\nread_bytes: 0\nwrite_bytes: 0\ncancelled_write_bytes: {cancelled}\n",
            u8::from(r != 0), u8::from(w != 0)
        );
        if file.stat().mode.perms != 0o400 || &buf[..n] != s.as_bytes() {
            return Err("wrong I/O counters or file mode");
        }
        Ok(())
    }
    with_thread_group(namespaced, |v| {
        procfs::install_io_accounting_hook(crate::handlers::io_accounting_for_pid);
        let prev = procfs::__test_thread_stat_hook_swap(Some(crate::handlers::proc_thread_stat));
        let result = (|| {
            set_task(TG_THREAD_TASK);
            let root = ProcFs.root();
            let group = root.lookup_dir(&v.pid.to_string()).ok_or("missing group")?;
            let tasks = group.lookup_dir("task").ok_or("missing task")?;
            let group_io = group.lookup("io").ok_or("missing group I/O")?;
            let leader = tasks
                .lookup_dir(&v.pid.to_string())
                .ok_or("missing leader")?;
            let leader_io = leader.lookup("io").ok_or("missing leader I/O")?;
            let worker = tasks
                .lookup_dir(&v.tid.to_string())
                .ok_or("missing worker")?;
            if !worker.iter().any(|entry| entry.name == "io") {
                return Err("task readdir omitted io");
            }
            let worker_io = worker.lookup("io").ok_or("missing worker I/O")?;
            let alias = root
                .lookup_dir(&v.tid.to_string())
                .and_then(|d| d.lookup("io"))
                .ok_or("missing /proc/TID/io")?;
            let thread_self = root
                .lookup_dir("thread-self")
                .and_then(|d| d.lookup("io"))
                .ok_or("missing thread-self/io")?;
            let worker_task = crate::task::task_get(TG_THREAD_TASK).ok_or("missing task owner")?;
            crate::handlers::io_account_read(TG_LEADER_TASK, 32);
            crate::handlers::io_account_write(TG_THREAD_TASK, 64);
            worker_task.storage_io.add_cancelled_write_bytes(4096);
            expect(&*group_io, 32, 64, 4096)?;
            expect(&*leader_io, 32, 0, 0)?;
            for node in [&worker_io, &alias, &thread_self] {
                expect(node.as_ref(), 0, 64, 4096)?;
            }
            if crate::handlers::io_accounting_for_pid(TG_OTHER_PID, Some(TG_THREAD_TID)).is_some() {
                return Err("thread bound into unrelated process");
            }
            set_task(TG_OTHER_TASK);
            crate::handlers::__test_set_caps(TG_OTHER_TASK, 0, 0);
            crate::handlers::__test_set_fsids(TG_OTHER_TASK, 1000, 1000);
            for node in [&worker_io, &group_io] {
                if crate::handlers::poll_blocking(node.read(0, &mut [0; 128]))
                    != Some(Err(FsError::PermissionDenied))
                {
                    return Err("I/O read bypassed filesystem credential check");
                }
            }
            set_task(TG_LEADER_TASK);
            crate::task::release_task(TG_THREAD_TASK);
            // An already-submitted storage operation can finish after exit.
            worker_task.storage_io.add_cancelled_write_bytes(4096);
            expect(&*group_io, 32, 64, 8192)?;
            let _ = crate::task::Task::new_registered(TG_THREAD_TASK, TG_GROUP);
            if crate::handlers::poll_blocking(worker_io.read(0, &mut [0; 128]))
                != Some(Err(FsError::NoSuchProcess))
            {
                return Err("retained I/O inode followed a recycled task number");
            }
            crate::task::task_get(TG_OTHER_TASK)
                .ok_or("missing child")?
                .storage_io
                .add_cancelled_write_bytes(512);
            crate::handlers::account_reaped_child(TG_LEADER_TASK, TG_OTHER_PID);
            expect(&*group_io, 32, 64, 8704)?;
            let body = tg_read(&alloc::format!("{}/{}/task/{}/io", v.base, v.pid, v.pid))?;
            if !body.starts_with("rchar: 32\nwchar: 0\n") {
                return Err("htop-style open and read returned the wrong leader counters");
            }
            Ok(())
        })();
        procfs::__test_thread_stat_hook_restore(prev);
        result
    })
}

fn smoke_htop_io_paths() -> TestResult {
    check_htop_io_paths(false)
}
kernel_test_in!("userspace/io_accounting", smoke_htop_io_paths);

#[cfg(feature = "container")]
fn smoke_htop_io_in_pid_namespace() -> TestResult {
    check_htop_io_paths(true)
}
#[cfg(feature = "container")]
kernel_test_in!("userspace/io_accounting", smoke_htop_io_in_pid_namespace);

fn tg_readlink(path: &str) -> Result<alloc::string::String, &'static str> {
    let p = alloc::format!("{}\0", path);
    let mut buf = [0u8; 64];
    match call_readlink(p.as_ptr() as u64, buf.as_mut_ptr() as u64, buf.len() as u64) {
        Some(n) if n > 0 => core::str::from_utf8(&buf[..n as usize])
            .map(alloc::string::String::from)
            .map_err(|_| "readlink target not utf-8"),
        _ => Err("readlink failed"),
    }
}

#[cfg(feature = "container")]
fn check_thread_namespace_paths(namespaced: bool) -> TestResult {
    use narf_filesystem::FileOps;
    with_thread_group(namespaced, |v| {
        narf_filesystem::procfs::install_ns_proc_hooks(
            crate::handlers::proc_ns_readlink,
            crate::handlers::proc_ns_mountinfo,
            crate::handlers::proc_ns_idmap_open,
            crate::handlers::proc_ns_idmap_owners,
        );
        set_task(TG_THREAD_TASK);
        crate::namespaces::unshare_uts(TG_THREAD_TASK);
        let result = (|| {
            let leader = crate::handlers::namespace_fd_for_task(
                TG_LEADER_TASK,
                crate::namespaces::NsFlavour::Uts,
            )
            .ok_or("leader UTS namespace missing")?;
            for (name, flavour) in [
                ("pid", crate::namespaces::NsFlavour::Pid),
                ("uts", crate::namespaces::NsFlavour::Uts),
            ] {
                let expected = crate::handlers::namespace_fd_for_task(TG_THREAD_TASK, flavour)
                    .ok_or("thread namespace missing")?;
                if name == "uts" && expected.ino() == leader.ino() {
                    return Err("fixture did not give the thread a distinct namespace");
                }
                let directory = alloc::format!("/proc/{}/task/{}", v.pid, v.tid);
                let path = alloc::format!("{directory}/ns/{name}");
                if tg_stat_ino(&path) != Ok(expected.ino())
                    || tg_readlink(&path)? != expected.link_text()
                    || tg_readlink(&alloc::format!("/proc/thread-self/ns/{name}"))?
                        != expected.link_text()
                {
                    return Err("thread namespace path lost its identity or reader PID view");
                }
                // htop holds the thread directory and calls fstatat("ns/pid").
                let directory = alloc::format!("{directory}\0");
                let fd = match call_open(directory.as_ptr() as u64, 0o200000) {
                    Some(fd) if fd >= 0 => fd as u64,
                    _ => return Err("thread directory open failed"),
                };
                let relative = alloc::format!("ns/{name}\0");
                let mut stat = [0u64; 32];
                let got = call(
                    Syscall::Newfstatat.raw(),
                    a3(fd, relative.as_ptr() as u64, stat.as_mut_ptr() as u64, 0),
                );
                let _ = call(Syscall::Close.raw(), a0(fd));
                if got != Some(0) || stat[1] != expected.ino() {
                    return Err("relative thread namespace stat failed or returned link inode");
                }
            }
            if !namespaced {
                let wrong_group =
                    alloc::format!("/proc/{TG_OTHER_PID}/task/{TG_THREAD_TID}/ns/pid");
                if tg_stat_ino(&wrong_group) != Err(Some(ENOENT)) {
                    return Err("namespace shortcut accepted a thread from the wrong process");
                }
            }
            let missing = alloc::format!("/proc/{}/task/999999/ns/pid", v.pid);
            if tg_stat_ino(&missing) != Err(Some(ENOENT)) {
                return Err("namespace shortcut accepted an absent thread");
            }
            Ok(())
        })();
        crate::namespaces::release_task(TG_THREAD_TASK);
        result
    })
}

#[cfg(feature = "container")]
fn smoke_abi_proc2_thread_namespace_paths() -> TestResult {
    check_thread_namespace_paths(false)
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/proc_snapshot",
    smoke_abi_proc2_thread_namespace_paths
);

/// `proc_ns_get_link`: a namespace link of another process is followed with
/// ptrace access to it, by open, the stat family, access and the ioctls of a
/// pidfd alike; one's own always is.
#[cfg(feature = "container")]
fn smoke_abi_proc2_namespace_links_need_ptrace_access() -> TestResult {
    with_thread_group(false, |v| {
        let theirs = alloc::format!("/proc/{}/ns/pid\0", v.pid);
        let own = "/proc/self/ns/pid\0";
        let follow = |path: &str| {
            let mut stat = [0u64; 32];
            let path = path.as_ptr() as u64;
            let opened = call_open(path, 0).map(|fd| {
                if fd >= 0 {
                    let _ = call(Syscall::Close.raw(), a0(fd as u64));
                }
                fd.min(0)
            });
            [
                opened,
                call_stat(path, stat.as_mut_ptr() as u64),
                call_access(path, 0),
                // statx(AT_FDCWD, path, 0, STATX_BASIC_STATS, &stat)
                call(
                    Syscall::Statx.raw(),
                    a4(-100i64 as u64, path, 0, 0x7FF, stat.as_mut_ptr() as u64),
                ),
            ]
        };
        set_task(TG_OTHER_TASK);
        if follow(&theirs) != [Some(0); 4] {
            return Err("root could not follow a namespace link");
        }
        // PIDFD_GET_PID_NAMESPACE, which leads to the same descriptor.
        let get = |pidfd: u64, arg: u64| {
            call(Syscall::Ioctl.raw(), a2(pidfd, 0xff05, arg)).map(|fd| {
                if fd >= 0 {
                    let _ = call(Syscall::Close.raw(), a0(fd as u64));
                }
                fd.min(0)
            })
        };
        let open = |pid: u64| {
            call(Syscall::PidfdOpen.raw(), a1(pid, 0))
                .filter(|fd| *fd >= 0)
                .map(|fd| fd as u64)
                .ok_or("pidfd_open failed")
        };
        let (their_pidfd, own_pidfd) = (open(v.pid)?, open(TG_OTHER_PID)?);
        if get(their_pidfd, 0) != Some(0) || get(their_pidfd, 1) != Some(EINVAL) {
            return Err("root got no namespace from a pidfd");
        }
        crate::handlers::__test_set_caps(TG_OTHER_TASK, 0, 0);
        crate::handlers::__test_set_fsids(TG_OTHER_TASK, 1000, 1000);
        if follow(&theirs) != [Some(EACCES); 4] {
            return Err("another user's namespace link was followed");
        }
        if get(their_pidfd, 0) != Some(EACCES) {
            return Err("another user's namespace came from a pidfd");
        }
        if follow(own) != [Some(0); 4] || get(own_pidfd, 0) != Some(0) {
            return Err("a process could not follow its own namespace link");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/proc_snapshot",
    smoke_abi_proc2_namespace_links_need_ptrace_access
);

#[cfg(feature = "container")]
fn smoke_abi_proc2_thread_namespace_paths_in_pid_namespace() -> TestResult {
    check_thread_namespace_paths(true)
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/proc_snapshot",
    smoke_abi_proc2_thread_namespace_paths_in_pid_namespace
);

/// `stat(path)` → `Ok(st_ino)` or `Err(raw return)`. `st_ino` is the second
/// u64 of `struct stat` on both x86_64 and the generic (aarch64) layout.
fn tg_stat_ino(path: &str) -> Result<u64, Option<i64>> {
    let p = alloc::format!("{}\0", path);
    let mut sb = [0u64; 32];
    match call_stat(p.as_ptr() as u64, sb.as_mut_ptr() as u64) {
        Some(0) => Ok(sb[1]),
        other => Err(other),
    }
}

fn tg_read(path: &str) -> Result<alloc::string::String, &'static str> {
    let p = alloc::format!("{}\0", path);
    let mut buf = [0u8; 2048];
    let n = read_proc_file(p.as_bytes(), &mut buf)?;
    core::str::from_utf8(&buf[..n])
        .map(alloc::string::String::from)
        .map_err(|_| "proc file not utf-8")
}

/// (a)+(d): readlink of both magic links from the sibling thread (and, as the
/// contrast, from the leader).
fn tg_check_links(v: &TgView) -> Result<(), &'static str> {
    let self_link = alloc::format!("{}/self", v.base);
    let thread_link = alloc::format!("{}/thread-self", v.base);

    set_task(TG_THREAD_TASK);
    if tg_readlink(&self_link)? != alloc::format!("{}", v.pid) {
        return Err("sibling thread: /proc/self is not \"<tgid>\"");
    }
    let got = tg_readlink(&thread_link)?;
    if got == alloc::format!("{}/task/{}", v.pid, v.pid) {
        return Err("sibling thread: /proc/thread-self named the LEADER's task entry");
    }
    if got != alloc::format!("{}/task/{}", v.pid, v.tid) {
        return Err("sibling thread: /proc/thread-self is not \"<tgid>/task/<tid>\"");
    }

    // Negative: the leader's thread-self names the leader, never the sibling.
    set_task(TG_LEADER_TASK);
    if tg_readlink(&self_link)? != alloc::format!("{}", v.pid) {
        return Err("leader: /proc/self is not \"<tgid>\"");
    }
    if tg_readlink(&thread_link)? != alloc::format!("{}/task/{}", v.pid, v.pid) {
        return Err("leader: /proc/thread-self is not \"<tgid>/task/<tgid>\"");
    }
    Ok(())
}

/// (e): `/proc/thread-self/...` resolves to the CALLING thread's task entry,
/// and `/proc/<tgid>/task/` names every thread of the group.
fn tg_check_task_entries(v: &TgView) -> Result<(), &'static str> {
    let b = &v.base;
    set_task(TG_THREAD_TASK);
    for tid in [v.pid, v.tid] {
        let row = tg_read(&alloc::format!("{}/{}/task/{tid}/stat", b, v.pid))?;
        if row
            .split_whitespace()
            .next()
            .and_then(|n| n.parse::<u64>().ok())
            != Some(tid)
        {
            return Err("thread stat did not identify the reader-visible member");
        }
    }
    let own = tg_stat_ino(&alloc::format!("{}/{}/task/{}/comm", b, v.pid, v.tid))
        .map_err(|_| "/proc/<tgid>/task/<sibling tid> does not resolve")?;
    let leader = tg_stat_ino(&alloc::format!("{}/{}/task/{}/comm", b, v.pid, v.pid))
        .map_err(|_| "/proc/<tgid>/task/<tgid> does not resolve")?;
    let via_self = tg_stat_ino(&alloc::format!("{}/thread-self/comm", b))
        .map_err(|_| "sibling thread: /proc/thread-self/comm does not resolve")?;
    if own == leader {
        return Err("task/<sibling> and task/<leader> share an inode");
    }
    if via_self != own {
        return Err(
            "sibling thread: /proc/thread-self resolved to a task entry other than its own",
        );
    }
    // The leader's /proc/thread-self is the leader's entry.
    set_task(TG_LEADER_TASK);
    if tg_stat_ino(&alloc::format!("{}/thread-self/comm", b)) != Ok(leader) {
        return Err("leader: /proc/thread-self did not resolve to task/<tgid>");
    }
    // Negative: a pid that is not a thread of this group has no task entry
    // (proc_task_lookup -> -ENOENT).
    if tg_stat_ino(&alloc::format!(
        "{}/{}/task/{}/comm",
        b,
        v.pid,
        TG_OTHER_PID
    )) != Err(Some(ENOENT))
    {
        return Err("/proc/<tgid>/task/<pid of another process> did not fail with ENOENT");
    }
    Ok(())
}

/// (c): `/proc/self/maps` read by the sibling thread shows the group's mm —
/// byte-identical to what the leader reads.
fn tg_check_maps(v: &TgView) -> Result<(), &'static str> {
    let maps = alloc::format!("{}/self/maps", v.base);
    let needle = alloc::format!("{:08x}-{:08x} rw-p", v.region, v.region + TG_REGION_LEN);
    set_task(TG_THREAD_TASK);
    let from_thread = tg_read(&maps)?;
    set_task(TG_LEADER_TASK);
    let from_leader = tg_read(&maps)?;
    if !from_thread.contains(&needle) {
        return Err("sibling thread: /proc/self/maps is missing the group's VMA (empty mm view)");
    }
    if !from_leader.contains(&needle) {
        return Err("leader: /proc/self/maps is missing the group's VMA");
    }
    if from_thread != from_leader {
        return Err("sibling thread and leader read different /proc/self/maps");
    }
    Ok(())
}

fn smoke_abi_proc2_self_links_from_sibling_thread() -> TestResult {
    with_thread_group(false, tg_check_links)
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_self_links_from_sibling_thread
);

fn smoke_abi_proc2_thread_self_resolves_caller_task_entry() -> TestResult {
    with_thread_group(false, tg_check_task_entries)
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_thread_self_resolves_caller_task_entry
);

fn smoke_abi_proc2_self_maps_from_sibling_thread() -> TestResult {
    with_thread_group(false, |v| {
        tg_check_maps(v)?;
        // Negative: an UNRELATED process reading /proc/<tgid>/maps must see the
        // group's mm or nothing — never its own. The fixture's single test mm
        // is what every reader's "current mm" resolves to, so a fix that
        // falls back to the reader's own mm would wrongly show the VMA here.
        set_task(TG_OTHER_TASK);
        let foreign = tg_read(&alloc::format!("{}/{}/maps", v.base, v.pid))?;
        if foreign.contains(&alloc::format!("{:08x}-", v.region)) {
            return Err("an unrelated reader's own mm was rendered as /proc/<tgid>/maps");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_self_maps_from_sibling_thread);

/// Chromium's Crashpad finds an ELF image by subtracting the `/proc/maps`
/// file offset from a PT_LOAD VMA. A zero offset makes it read the first code
/// bytes as an ELF header; no pathname leaves no way to recover the image.
/// Exercise the production procfs hook rather than only its renderer.
fn smoke_abi_proc2_maps_preserve_loader_image_provenance() -> TestResult {
    with_thread_group(false, |v| {
        let mapping = crate::process::LoadedMapping {
            addr: v.region,
            len: TG_REGION_LEN,
            file_len: TG_REGION_LEN,
            pgoff: 0x3000,
            prot: 3,
            device: (8 << 8) | 19,
            inode: 42,
            filename: None,
        };
        crate::handlers::__test_set_proc_image_mappings(
            TG_LEADER_TASK,
            core::slice::from_ref(&mapping),
            "/usr/bin/narf-maps-test",
        );
        let result = (|| {
            set_task(TG_THREAD_TASK);
            let maps = tg_read(&alloc::format!("{}/self/maps", v.base))?;
            let expected = alloc::format!(
                "{:08x}-{:08x} rw-p 00003000 08:13 42",
                v.region,
                v.region + TG_REGION_LEN,
            );
            if maps.contains(&maps_line(expected, "/usr/bin/narf-maps-test")) {
                Ok(())
            } else {
                Err("/proc/self/maps lost the loader image offset or pathname")
            }
        })();
        crate::handlers::__test_clear_proc_image_mappings(TG_LEADER_TASK);
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_maps_preserve_loader_image_provenance
);

fn smoke_abi_proc2_statm_main_image_text_extent() -> TestResult {
    with_thread_group(false, |v| {
        let mut mappings = alloc::vec![crate::process::LoadedMapping {
            addr: v.region,
            len: 0x9000,
            file_len: 0x1001,
            pgoff: 0,
            prot: 5,
            device: 0,
            inode: 0,
            filename: None,
        }];
        // Two main executable segments with a gap: Linux counts the extent,
        // not their sum. File size, not BSS/memsz, determines end_code.
        let mut second = mappings[0].clone();
        second.addr += 0x4000;
        mappings.push(second);
        let mut interpreter = mappings[0].clone();
        interpreter.addr += 0x100000;
        interpreter.filename = Some(alloc::string::String::from("/lib/ld.so"));
        mappings.push(interpreter);
        crate::handlers::__test_set_proc_image_mappings(TG_LEADER_TASK, &mappings, "/bin/test");
        let result = (|| {
            set_task(TG_THREAD_TASK);
            let statm = tg_read(&alloc::format!("{}/self/statm", v.base))?;
            let fields: alloc::vec::Vec<&str> = statm.split_whitespace().collect();
            if fields.len() != 7 || fields[3] != "6" || fields[5] == "0" {
                return Err("statm lost the main ELF extent or aggregate data/stack count");
            }
            Ok(())
        })();
        crate::handlers::__test_clear_proc_image_mappings(TG_LEADER_TASK);
        result
    })
}
kernel_test_in!(
    "syscall_abi/proc_snapshot",
    smoke_abi_proc2_statm_main_image_text_extent
);

/// A scheduler-spawned user task with `count` one-page anonymous VMAs, each
/// followed by a one-page hole so no two merge. `/proc/<pid>/maps` reads
/// this task's mm from the scheduler's live registry, the production path,
/// not the test harness's current-mm lookup.
fn with_live_maps_task(
    pid: u64,
    count: u64,
    body: impl FnOnce(&str, u64) -> Result<(), &'static str>,
) -> TestResult {
    const BASE_VA: u64 = 0x0000_0073_0000_0000;
    // SAFETY: kernel tests run after paging is enabled. `new_for_user` creates
    // an inactive user root inheriting only the kernel half.
    let mm = match unsafe { narf_memory::AddressSpace::new_for_user() } {
        Ok(mm) => alloc::sync::Arc::new(mm),
        Err(_) => return TestResult::Fail("AddressSpace::new_for_user failed"),
    };
    for i in 0..count {
        let mapped = mm.map_region(narf_memory::Region {
            base: narf_memory::VirtAddr::new(BASE_VA + i * 0x2000),
            len: 0x1000,
            perms: narf_memory::RegionPerms::READ
                | narf_memory::RegionPerms::WRITE
                | narf_memory::RegionPerms::ANON_MERGEABLE,
            phys: alloc::vec::Vec::new().into(),
        });
        if mapped.is_err() {
            return TestResult::Fail("live-task fixture map_region failed");
        }
    }
    narf_scheduler::__reset_queues_for_test();
    narf_scheduler::spawn_user(
        narf_scheduler::TaskId(pid),
        core::future::pending::<()>(),
        narf_scheduler::TaskSpec::unthrottled(),
        mm,
    );
    let outcome = with_procfs(pid, "livemaps", &["livemaps"], 1, |base| {
        // An UNRELATED reader: never the target, never in its thread group,
        // so the harness's current-mm fallback cannot answer for it.
        set_task(FAKE_TASK);
        body(base, BASE_VA)
    });
    // Dropping the slot unregisters the live mm.
    narf_scheduler::__reset_queues_for_test();
    crate::task::release_task(pid);
    outcome
}

/// `/proc/<pid>/maps` of another live process renders that process's mm
/// (`proc_mem_open` -> `task->mm`). It used to come from a ready-queue scan,
/// which misses a task while a CPU polls it, while it is staged in a remote
/// wake inbox, and right after an exec during a poll; each rendered an empty
/// file, e.g. `cat /proc/1/maps` under systemd.
fn smoke_abi_proc2_maps_of_live_unrelated_task() -> TestResult {
    with_live_maps_task(0x5A70, 2, |base, va| {
        let maps = tg_read(&alloc::format!("{}/{}/maps", base, 0x5A70))?;
        // Linux width: `seq_put_hex_ll(.., 8)`, a minimum, not 16.
        let first = alloc::format!("{:08x}-{:08x} rw-p 00000000 00:00 0 \n", va, va + 0x1000);
        let second = alloc::format!(
            "{:08x}-{:08x} rw-p 00000000 00:00 0 \n",
            va + 0x2000,
            va + 0x3000
        );
        if maps.is_empty() {
            return Err("/proc/<pid>/maps of a live task read back empty");
        }
        if !maps.contains(&first) || !maps.contains(&second) {
            return Err("/proc/<pid>/maps lacked the live task's VMAs");
        }
        if maps.find(&first) > maps.find(&second) {
            return Err("/proc/<pid>/maps not sorted by address");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_maps_of_live_unrelated_task);

/// A maps file larger than one read: successive small `read()`s continue
/// exactly where the previous one stopped (seq_file `m->index`), across page
/// boundaries, and end with a zero-length read. Their concatenation is the
/// whole file, one line per VMA in address order.
fn smoke_abi_proc2_maps_many_vmas_read_in_pieces() -> TestResult {
    const PID: u64 = 0x5A71;
    const COUNT: u64 = 300;
    with_live_maps_task(PID, COUNT, |base, va| {
        let path = alloc::format!("{}/{}/maps\0", base, PID);
        let fd = match call_open(path.as_ptr() as u64, 0) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open of /proc/<pid>/maps failed"),
        };
        let mut whole = alloc::vec::Vec::new();
        let mut chunk = [0u8; 97];
        let result = loop {
            match call(
                Syscall::Read.raw(),
                a2(fd, chunk.as_mut_ptr() as u64, chunk.len() as u64),
            ) {
                Some(0) => break Ok(()),
                Some(n) if n > 0 => whole.extend_from_slice(&chunk[..n as usize]),
                _ => break Err("read of /proc/<pid>/maps failed"),
            }
            if whole.len() > 256 * 1024 {
                break Err("/proc/<pid>/maps reads never reached EOF");
            }
        };
        let _ = call(Syscall::Close.raw(), a0(fd));
        result?;
        let text = core::str::from_utf8(&whole).map_err(|_| "maps not utf-8")?;
        if text.len() <= 4096 {
            return Err("fixture too small to cross a page of maps output");
        }
        let mut seen = 0u64;
        let mut last: Option<u64> = None;
        for line in text.lines() {
            let start = line
                .split('-')
                .next()
                .and_then(|h| u64::from_str_radix(h, 16).ok())
                .ok_or("maps line without a hex start address")?;
            if last.is_some_and(|prev| start <= prev) {
                return Err("maps lines out of address order across reads");
            }
            last = Some(start);
            let end = start + 0x1000;
            if (va..va + COUNT * 0x2000).contains(&start) {
                if line != alloc::format!("{:08x}-{:08x} rw-p 00000000 00:00 0 ", start, end) {
                    return Err("a maps line was split or corrupted across reads");
                }
                seen += 1;
            }
        }
        if seen != COUNT {
            return Err("piecewise reads lost or duplicated maps lines");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_maps_many_vmas_read_in_pieces);

const MAPS_FILE_DIR: &[u8] = b"/abi-mapsfile\0";
const MAPS_FILE: &[u8] = b"/abi-mapsfile/libmaps.so\0";
const MAPS_FILE_PATH: &str = "/abi-mapsfile/libmaps.so";

/// The `MAJOR:MINOR` text `show_vma_header_prefix` prints for a Linux
/// `st_dev` (`new_decode_dev`: twelve-bit major at bit 8, minor split around
/// it), each half `%02x`.
/// A line of maps that ends in a name, which starts in column 73 (`seq_pad`).
fn maps_line(fields: alloc::string::String, name: &str) -> alloc::string::String {
    alloc::format!("{fields:<72} {name}")
}

fn maps_dev_text(st_dev: u64) -> alloc::string::String {
    let major = (st_dev >> 8) & 0x0fff;
    let minor = (st_dev & 0xff) | ((st_dev >> 12) & !0xff);
    alloc::format!("{:02x}:{:02x}", major, minor)
}

/// Inside the thread-group procfs fixture, create a four-page file on a
/// scratch tmpfs, keep it open read-write, and hand `body` its fd plus the
/// `(st_dev, st_ino)` `fstat` reports for that fd.
fn with_maps_file(
    body: impl FnOnce(&TgView, u64, u64, u64) -> Result<(), &'static str>,
) -> TestResult {
    const O_RDWR: u64 = 2;
    const O_CREAT: u64 = 0o100;
    const AT_FDCWD: u64 = -100i64 as u64;
    with_thread_group(false, |v| {
        let margs = SyscallArgs {
            arg0: c"none".as_ptr() as u64,
            arg1: MAPS_FILE_DIR.as_ptr() as u64,
            arg2: c"tmpfs".as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), margs) != Some(0) {
            return Err("fixture: mounting the scratch tmpfs failed");
        }
        let result = (|| {
            let fd = match call(
                Syscall::Openat.raw(),
                a3(AT_FDCWD, MAPS_FILE.as_ptr() as u64, O_CREAT | O_RDWR, 0o644),
            ) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("fixture: creating the mapped file failed"),
            };
            let inner = (|| {
                let page = [0x5au8; 4096];
                for _ in 0..4 {
                    if call(
                        Syscall::Write.raw(),
                        a2(fd, page.as_ptr() as u64, page.len() as u64),
                    ) != Some(4096)
                    {
                        return Err("fixture: filling the mapped file failed");
                    }
                }
                let mut sb = [0u8; 144];
                if call(Syscall::Fstat.raw(), a1(fd, sb.as_mut_ptr() as u64)) != Some(0) {
                    return Err("fixture: fstat of the mapped file failed");
                }
                let dev = u64::from_ne_bytes(sb[0..8].try_into().unwrap());
                let ino = u64::from_ne_bytes(sb[8..16].try_into().unwrap());
                if ino == 0 {
                    return Err("fixture: the tmpfs file has no inode number");
                }
                body(v, fd, dev, ino)
            })();
            let _ = call(Syscall::Close.raw(), a0(fd));
            inner
        })();
        const MNT_DETACH: u64 = 1 << 1;
        let _ = call(
            Syscall::Umount2.raw(),
            a1(MAPS_FILE_DIR.as_ptr() as u64, MNT_DETACH),
        );
        result
    })
}

/// `mmap(NULL, len, PROT_READ, MAP_PRIVATE, fd, offset)` — the shape ld.so
/// uses for a DSO's read-only segments.
fn maps_map_private(fd: u64, len: u64, offset: u64) -> Result<u64, &'static str> {
    match call(
        Syscall::Mmap.raw(),
        SyscallArgs {
            arg0: 0,
            arg1: len,
            arg2: 1,
            arg3: 0x02,
            arg4: fd,
            arg5: offset,
        },
    ) {
        Some(addr) if addr > 0 => Ok(addr as u64),
        _ => Err("MAP_PRIVATE mmap of the tmpfs file failed"),
    }
}

/// An ordinary file `mmap` at a nonzero offset renders in `/proc/<pid>/maps`
/// exactly as `show_map_vma` does: `vm_pgoff << PAGE_SHIFT`, the backing
/// inode's `MAJOR:MINOR` and `i_ino` (both agreeing with `fstat` of the fd),
/// and the file's path. Crashpad groups a DSO's VMAs by `(dev, ino)` and
/// reads the ELF header at the offset-0 one; an anonymous-looking
/// `00000000 00:00 0` DSO mapping is "Incorrect ELF magic number".
fn smoke_abi_proc2_maps_file_mmap_reports_provenance() -> TestResult {
    with_maps_file(|v, fd, dev, ino| {
        let base = maps_map_private(fd, 0x3000, 0x1000)?;
        let result = (|| {
            set_task(TG_THREAD_TASK);
            let maps = tg_read(&alloc::format!("{}/self/maps", v.base))?;
            let expected = alloc::format!(
                "{:08x}-{:08x} r--p 00001000 {} {}",
                base,
                base + 0x3000,
                maps_dev_text(dev),
                ino,
            );
            if maps.contains(&maps_line(expected, MAPS_FILE_PATH)) {
                Ok(())
            } else {
                Err("/proc/self/maps lost a file mmap's offset, dev, inode or pathname")
            }
        })();
        set_task(FAKE_TASK);
        let _ = call(Syscall::Munmap.raw(), a1(base, 0x3000));
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_maps_file_mmap_reports_provenance
);

/// `show_map_vma` prints a memfd mapping's `d_path`, `/memfd:<name>
/// (deleted)`, after its dev and inode — the memfd has no open path.
fn smoke_abi_proc2_maps_memfd_mmap_names_the_memfd() -> TestResult {
    with_thread_group(false, |v| {
        let fd = match call(
            Syscall::MemfdCreate.raw(),
            a1(c"narf-maps".as_ptr() as u64, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("memfd_create"),
        };
        let result = (|| {
            if call(Syscall::Ftruncate.raw(), a1(fd, 0x1000)) != Some(0) {
                return Err("ftruncate of the memfd failed");
            }
            let base = maps_map_private(fd, 0x1000, 0)?;
            set_task(TG_THREAD_TASK);
            let maps = tg_read(&alloc::format!("{}/self/maps", v.base));
            set_task(FAKE_TASK);
            let _ = call(Syscall::Munmap.raw(), a1(base, 0x1000));
            let prefix = alloc::format!("{:08x}-{:08x} r--p 00000000 ", base, base + 0x1000);
            let line = maps?
                .lines()
                .find(|l| l.starts_with(&prefix))
                .map(alloc::string::String::from)
                .ok_or("the memfd mapping is missing from /proc/self/maps")?;
            if line.ends_with(" /memfd:narf-maps (deleted)") {
                Ok(())
            } else {
                Err("a memfd mapping should be named /memfd:<name> (deleted)")
            }
        })();
        let _ = call(Syscall::Close.raw(), a0(fd));
        result
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_maps_memfd_mmap_names_the_memfd
);

/// Punching the middle page out of a file mapping leaves two VMAs; Linux's
/// `__split_vma` advances the tail's `vm_pgoff`, so each half reports the
/// file offset of its own first byte, with the same dev/inode/pathname.
fn smoke_abi_proc2_maps_file_mmap_split_keeps_offsets() -> TestResult {
    with_maps_file(|v, fd, dev, ino| {
        let base = maps_map_private(fd, 0x3000, 0x1000)?;
        let result = (|| {
            if call(Syscall::Munmap.raw(), a1(base + 0x1000, 0x1000)) != Some(0) {
                return Err("munmap of the middle page failed");
            }
            set_task(TG_THREAD_TASK);
            let maps = tg_read(&alloc::format!("{}/self/maps", v.base))?;
            let head = alloc::format!(
                "{:08x}-{:08x} r--p 00001000 {} {}",
                base,
                base + 0x1000,
                maps_dev_text(dev),
                ino,
            );
            let tail = alloc::format!(
                "{:08x}-{:08x} r--p 00003000 {} {}",
                base + 0x2000,
                base + 0x3000,
                maps_dev_text(dev),
                ino,
            );
            if !maps.contains(&maps_line(head, MAPS_FILE_PATH)) {
                return Err("the head of a split file mapping lost its provenance");
            }
            if !maps.contains(&maps_line(tail, MAPS_FILE_PATH)) {
                return Err("the tail of a split file mapping did not advance its offset");
            }
            Ok(())
        })();
        set_task(FAKE_TASK);
        let _ = call(Syscall::Munmap.raw(), a1(base, 0x3000));
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_maps_file_mmap_split_keeps_offsets
);

/// Negative: a private anonymous mapping has no `vm_file`, so `show_map_vma`
/// leaves offset, dev and inode zero and prints no pathname — even while a
/// file mapping sits in the same mm.
fn smoke_abi_proc2_maps_anonymous_mmap_has_no_provenance() -> TestResult {
    with_maps_file(|v, fd, _dev, _ino| {
        let base = maps_map_private(fd, 0x1000, 0)?;
        let result = (|| {
            set_task(TG_THREAD_TASK);
            let maps = tg_read(&alloc::format!("{}/self/maps", v.base))?;
            let anonymous = alloc::format!(
                "{:08x}-{:08x} rw-p 00000000 00:00 0 \n",
                v.region,
                v.region + TG_REGION_LEN,
            );
            if !maps.contains(&anonymous) {
                return Err("an anonymous mapping acquired a file offset, dev, inode or path");
            }
            if maps.matches(MAPS_FILE_PATH).count() != 1 {
                return Err("the file's pathname was not rendered on exactly its own VMA");
            }
            Ok(())
        })();
        set_task(FAKE_TASK);
        let _ = call(Syscall::Munmap.raw(), a1(base, 0x1000));
        result
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_maps_anonymous_mmap_has_no_provenance
);

/// `stat(path)` → `Ok(st_nlink)`.
fn tg_stat_nlink(path: &str) -> Result<u64, Option<i64>> {
    let p = alloc::format!("{}\0", path);
    let mut sb = [0u8; STAT_SIZE];
    match call_stat(p.as_ptr() as u64, sb.as_mut_ptr() as u64) {
        Some(0) => Ok(stat_nlink(&sb)),
        other => Err(other),
    }
}

/// `/proc/<pid>/task` reports `2 + nr_threads` links (`fs/proc/base.c`:
/// `proc_pident_instantiate` sets 2, `proc_task_getattr` adds
/// `get_nr_threads`). Chromium's sandbox `IsSingleThreaded` does
/// `CHECK_LE(3, st_nlink)` on `/proc/self/task` and treats exactly 3 as
/// single-threaded; the old untracked `st_nlink = 1` crashed every launch.
fn smoke_abi_proc2_task_dir_nlink_counts_threads() -> TestResult {
    with_thread_group(false, |v| {
        set_task(TG_LEADER_TASK);
        let group = tg_stat_nlink(&alloc::format!("{}/{}/task", v.base, v.pid))
            .map_err(|_| "stat /proc/<tgid>/task failed")?;
        if group != 4 {
            return Err("two-thread group: /proc/<tgid>/task st_nlink != 2 + 2");
        }
        let via_self = tg_stat_nlink(&alloc::format!("{}/self/task", v.base))
            .map_err(|_| "stat /proc/self/task failed")?;
        if via_self != 4 {
            return Err("two-thread group: /proc/self/task st_nlink != 2 + 2");
        }
        let single = tg_stat_nlink(&alloc::format!("{}/{}/task", v.base, TG_OTHER_PID))
            .map_err(|_| "stat /proc/<single-threaded pid>/task failed")?;
        if single != 3 {
            return Err("single-threaded process: /proc/<pid>/task st_nlink != 3");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_task_dir_nlink_counts_threads);

/// A per-pid file opened while its process lived and read after the process
/// is gone answers -ESRCH (fs/proc/task_mmu.c m_start: `if (!priv->task)
/// return ERR_PTR(-ESRCH)`; fs/proc/base.c proc_single_show: `if (!task)
/// return -ESRCH`), not an empty read: an empty maps file is exactly what
/// glibc's pthread_getattr_np misreports as ENOENT.
fn smoke_abi_proc2_pid_file_read_after_exit_is_esrch() -> TestResult {
    with_thread_group(false, |v| {
        set_task(FAKE_TASK);
        let mut fds = [0u64; 2];
        for (slot, name) in fds.iter_mut().zip(["maps", "stat"]) {
            let p = alloc::format!("{}/{}/{}\0", v.base, TG_OTHER_PID, name);
            *slot = match call_open(p.as_ptr() as u64, 0) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => return Err("open of a live process's /proc/<pid> file failed"),
            };
        }
        // Positive: while the process lives, stat reads non-empty.
        let mut buf = [0u8; 512];
        let p = alloc::format!("{}/{}/stat\0", v.base, TG_OTHER_PID);
        if read_proc_file(p.as_bytes(), &mut buf)? == 0 {
            return Err("/proc/<pid>/stat of a live process read empty");
        }
        // It has no mm, like a kernel thread or a zombie: its maps are empty,
        // and its environ does not open (`proc_maps_open`, `__mem_open`).
        let r = call(
            Syscall::Read.raw(),
            a2(fds[0], buf.as_mut_ptr() as u64, buf.len() as u64),
        );
        let p = alloc::format!("{}/{}/environ\0", v.base, TG_OTHER_PID);
        if r != Some(0) || call_open(p.as_ptr() as u64, 0) != Some(ESRCH) {
            return Err("the memory files of a task without an mm");
        }
        // The process goes away (reaped) with its files still open.
        crate::task::release_task(TG_OTHER_TASK);
        for fd in fds {
            let r = call(
                Syscall::Read.raw(),
                a2(fd, buf.as_mut_ptr() as u64, buf.len() as u64),
            );
            if r != Some(ESRCH) {
                return Err(
                    "read of /proc/<pid>/{maps,stat} after the process went away was not -ESRCH",
                );
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_pid_file_read_after_exit_is_esrch
);

/// (b): all of the above from inside a PID namespace, where the group's own
/// numbers (inner) differ from the outer ProcessIds and from the TaskIds.
#[cfg(feature = "container")]
fn smoke_abi_proc2_self_links_from_sibling_thread_pidns() -> TestResult {
    with_thread_group(true, |v| {
        if v.pid != 1 || v.tid == TG_THREAD_TID {
            return Err("fixture did not give the group namespace-local numbers");
        }
        tg_check_links(v)?;
        tg_check_task_entries(v)?;
        tg_check_maps(v)?;
        // Negative: the OUTER numbers are not names in the reader's namespace.
        set_task(TG_THREAD_TASK);
        if tg_stat_ino(&alloc::format!(
            "{}/{}/task/{}/comm",
            v.base,
            v.pid,
            TG_THREAD_TID
        )) != Err(Some(ENOENT))
        {
            return Err("pidns: the sibling's OUTER tid resolved under task/");
        }
        if tg_stat_ino(&alloc::format!("{}/{}/comm", v.base, TG_GROUP)) != Err(Some(ENOENT)) {
            return Err("pidns: the group's OUTER tgid resolved in the reader's namespace");
        }
        Ok(())
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_proc2_self_links_from_sibling_thread_pidns
);

// ── fs_struct sharing (CLONE_FS) ────────────────────────────────────

const FS_PARENT: u64 = 0x7F51;
const FS_SHARER: u64 = 0x7F52;
const FS_FORKED: u64 = 0x7F53;
const FS_DIR: &[u8] = b"/abi-fsshare\0";

fn fs_getcwd() -> Result<alloc::string::String, &'static str> {
    let mut buf = [0u8; 128];
    match call(
        Syscall::Getcwd.raw(),
        a1(buf.as_mut_ptr() as u64, buf.len() as u64),
    ) {
        Some(n) if n > 0 => {
            let end = buf.iter().position(|&b| b == 0).unwrap_or(n as usize);
            core::str::from_utf8(&buf[..end])
                .map(alloc::string::String::from)
                .map_err(|_| "getcwd not utf-8")
        }
        _ => Err("getcwd failed"),
    }
}

fn fs_dir_visible() -> bool {
    let mut st = [0u8; 144];
    call(
        Syscall::Stat.raw(),
        a1(FS_DIR.as_ptr() as u64, st.as_mut_ptr() as u64),
    ) == Some(0)
}

/// Run `body` with three registered tasks and a scratch tmpfs mount, then put
/// every root, cwd and fs_struct share back.
fn with_fs_tasks(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        let margs = SyscallArgs {
            arg0: c"none".as_ptr() as u64,
            arg1: FS_DIR.as_ptr() as u64,
            arg2: c"tmpfs".as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), margs) != Some(0) {
            return Err("fixture: mounting the scratch tmpfs failed");
        }
        for task in [FS_PARENT, FS_SHARER, FS_FORKED] {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, task);
        }
        let r = body();
        for task in [FS_PARENT, FS_SHARER, FS_FORKED] {
            crate::handlers::__test_fs_release(task);
            crate::task::release_task(task);
        }
        crate::handlers::__test_root_dir_reset();
        crate::handlers::__test_cwd_reset();
        set_task(FAKE_TASK);
        const MNT_DETACH: u64 = 1 << 1;
        let _ = call(
            Syscall::Umount2.raw(),
            a1(FS_DIR.as_ptr() as u64, MNT_DETACH),
        );
        r
    })
}

/// `copy_fs` under CLONE_FS: the child shares the parent's `fs_struct`, so a
/// chdir or chroot by either is seen by both. Chromium's sandbox relies on it
/// (`ChrootToSafeEmptyDir`: a CLONE_FS|CLONE_VFORK child chroots and the
/// parent then CHECKs that "/proc" is gone). A child forked without CLONE_FS
/// keeps its own copy.
fn smoke_abi_proc2_clone_fs_shares_root_and_cwd() -> TestResult {
    with_fs_tasks(|| {
        set_task(FS_PARENT);
        if !fs_dir_visible() {
            return Err("fixture: the scratch directory is not visible");
        }
        crate::handlers::fs_fork(FS_PARENT, FS_SHARER, true);
        crate::handlers::fs_fork(FS_PARENT, FS_FORKED, false);
        if crate::handlers::__test_fs_users(FS_PARENT) != 2 {
            return Err("CLONE_FS did not count the child as a second fs_struct user");
        }

        set_task(FS_SHARER);
        if call(Syscall::Chdir.raw(), a0(FS_DIR.as_ptr() as u64)) != Some(0) {
            return Err("chdir in the CLONE_FS child failed");
        }
        set_task(FS_PARENT);
        if fs_getcwd()? != "/abi-fsshare" {
            return Err("CLONE_FS child's chdir did not move the parent's cwd");
        }
        set_task(FS_FORKED);
        if fs_getcwd()? != "/" {
            return Err("chdir leaked into a child forked without CLONE_FS");
        }

        set_task(FS_SHARER);
        if call(Syscall::Chroot.raw(), a0(FS_DIR.as_ptr() as u64)) != Some(0) {
            return Err("chroot in the CLONE_FS child failed");
        }
        set_task(FS_PARENT);
        if fs_dir_visible() {
            return Err("CLONE_FS child's chroot did not move the parent's root");
        }
        set_task(FS_FORKED);
        if !fs_dir_visible() {
            return Err("chroot leaked into a child forked without CLONE_FS");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_clone_fs_shares_root_and_cwd);

/// `unshare(CLONE_FS)` (`unshare_fs`) gives a shared `fs_struct` a private
/// copy: the caller keeps its cwd, and its later chdir no longer moves the
/// task it was sharing with.
fn smoke_abi_proc2_unshare_fs_privatizes_cwd() -> TestResult {
    const CLONE_FS: u64 = 0x200;
    with_fs_tasks(|| {
        set_task(FS_PARENT);
        if call(Syscall::Chdir.raw(), a0(FS_DIR.as_ptr() as u64)) != Some(0) {
            return Err("fixture chdir failed");
        }
        crate::handlers::fs_fork(FS_PARENT, FS_SHARER, true);

        set_task(FS_SHARER);
        if call(Syscall::Unshare.raw(), a0(CLONE_FS)) != Some(0) {
            return Err("unshare(CLONE_FS) failed");
        }
        if crate::handlers::__test_fs_users(FS_PARENT) != 1
            || crate::handlers::__test_fs_users(FS_SHARER) != 1
        {
            return Err("unshare(CLONE_FS) left the fs_struct shared");
        }
        if fs_getcwd()? != "/abi-fsshare" {
            return Err("unshare(CLONE_FS) lost the inherited cwd");
        }
        let root = b"/\0";
        if call(Syscall::Chdir.raw(), a0(root.as_ptr() as u64)) != Some(0) {
            return Err("chdir after unshare failed");
        }
        set_task(FS_PARENT);
        if fs_getcwd()? != "/abi-fsshare" {
            return Err("chdir after unshare(CLONE_FS) still moved the other task");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_unshare_fs_privatizes_cwd);

/// The shared `fs_struct` lives until its last user exits: the task that
/// created it exiting must not take the cwd away from a CLONE_FS sibling.
fn smoke_abi_proc2_clone_fs_outlives_creator() -> TestResult {
    with_fs_tasks(|| {
        set_task(FS_PARENT);
        if call(Syscall::Chdir.raw(), a0(FS_DIR.as_ptr() as u64)) != Some(0) {
            return Err("fixture chdir failed");
        }
        crate::handlers::fs_fork(FS_PARENT, FS_SHARER, true);
        crate::handlers::__test_fs_release(FS_PARENT);
        set_task(FS_SHARER);
        if fs_getcwd()? != "/abi-fsshare" {
            return Err("the creator's exit dropped the shared cwd");
        }
        if crate::handlers::__test_fs_users(FS_SHARER) != 1 {
            return Err("the creator's exit was not counted");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_clone_fs_outlives_creator);

/// A walk from a directory fd starts at that directory, wherever the caller's
/// root has since moved (`path_init` anchors on `f.file->f_path`). Chromium's
/// sandbox opens `/proc`, chroots into an empty directory, then
/// `openat(proc_fd, "self/fd/")` / `fstatat(proc_fd, "self/task/")`; NARF
/// re-rooted the fd's path under the new root and answered -ENOENT
/// (`proc_util.cc:80`). Absolute paths stay bounded by the new root.
fn smoke_abi_proc2_dirfd_outside_root_resolves_from_the_fd() -> TestResult {
    const O_RDONLY: u64 = 0;
    const O_CREAT: u64 = 0o100;
    const O_DIRECTORY: u64 = 0o200000;
    const AT_FDCWD: u64 = -100i64 as u64;
    const JAIL: &[u8] = b"/abi-fsjail\0";
    with_fs_tasks(|| {
        set_task(FS_PARENT);
        let file = b"/abi-fsshare/marker\0";
        match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, file.as_ptr() as u64, O_CREAT | O_RDONLY, 0o644),
        ) {
            Some(fd) if fd >= 0 => {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            _ => return Err("fixture: creating the marker file failed"),
        }
        let dirfd = match call(
            Syscall::Openat.raw(),
            a3(AT_FDCWD, FS_DIR.as_ptr() as u64, O_RDONLY | O_DIRECTORY, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("fixture: opening the directory fd failed"),
        };
        let jail = SyscallArgs {
            arg0: c"none".as_ptr() as u64,
            arg1: JAIL.as_ptr() as u64,
            arg2: c"tmpfs".as_ptr() as u64,
            ..Default::default()
        };
        if call(Syscall::Mount.raw(), jail) != Some(0) {
            let _ = call(Syscall::Close.raw(), a0(dirfd));
            return Err("fixture: mounting the jail failed");
        }
        let result = (|| {
            if call(Syscall::Chroot.raw(), a0(JAIL.as_ptr() as u64)) != Some(0) {
                return Err("fixture: chroot into the jail failed");
            }
            let rel = b"marker\0";
            let mut st = [0u8; 144];
            if call(
                Syscall::Newfstatat.raw(),
                a3(dirfd, rel.as_ptr() as u64, st.as_mut_ptr() as u64, 0),
            ) != Some(0)
            {
                return Err("fstatat(dirfd) re-rooted the fd's directory under the new root");
            }
            match call(
                Syscall::Openat.raw(),
                a3(dirfd, rel.as_ptr() as u64, O_RDONLY, 0),
            ) {
                Some(fd) if fd >= 0 => {
                    let _ = call(Syscall::Close.raw(), a0(fd as u64));
                }
                _ => return Err("openat(dirfd) re-rooted the fd's directory under the new root"),
            }
            // Negative: the absolute spelling is bounded by the new root.
            if call(
                Syscall::Newfstatat.raw(),
                a3(AT_FDCWD, file.as_ptr() as u64, st.as_mut_ptr() as u64, 0),
            ) == Some(0)
            {
                return Err("an absolute path escaped the new root");
            }
            Ok(())
        })();
        let _ = call(Syscall::Close.raw(), a0(dirfd));
        crate::handlers::__test_root_dir_reset();
        const MNT_DETACH: u64 = 1 << 1;
        let _ = call(Syscall::Umount2.raw(), a1(JAIL.as_ptr() as u64, MNT_DETACH));
        result
    })
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_dirfd_outside_root_resolves_from_the_fd
);

/// Chromium's exact sequence (`sandbox::Credentials::DropFileSystemAccess`
/// then `ProcUtil::HasOpenDirectory` / `ThreadHelpers::IsSingleThreaded`):
/// keep a `/proc` fd, chroot somewhere `/proc` is not, then walk
/// `self/fd/` and `self/task/` from that fd. The `self` magic link and the
/// procfs routing must still apply to a walk that starts outside the root.
fn proc_dirfd_survives_chroot_into(target: &[u8]) -> TestResult {
    with_setup(|| proc_dirfd_chroot_walk(target))
}
/// The walk of [`proc_dirfd_survives_chroot_into`] as the current task, for
/// a test that has placed that task first (in a PID namespace, say).
fn proc_dirfd_chroot_walk(target: &[u8]) -> Result<(), &'static str> {
    const O_RDONLY: u64 = 0;
    const O_DIRECTORY: u64 = 0o200000;
    const AT_FDCWD: u64 = -100i64 as u64;
    const JAIL: &[u8] = b"/abi-procjail\0";
    let proc_path = b"/proc\0";
    let proc_fd = match call(
        Syscall::Openat.raw(),
        a3(
            AT_FDCWD,
            proc_path.as_ptr() as u64,
            O_RDONLY | O_DIRECTORY,
            0,
        ),
    ) {
        Some(fd) if fd >= 0 => fd as u64,
        _ => return Err("fixture: opening /proc failed"),
    };
    let jail = SyscallArgs {
        arg0: c"none".as_ptr() as u64,
        arg1: JAIL.as_ptr() as u64,
        arg2: c"tmpfs".as_ptr() as u64,
        ..Default::default()
    };
    if call(Syscall::Mount.raw(), jail) != Some(0) {
        let _ = call(Syscall::Close.raw(), a0(proc_fd));
        return Err("fixture: mounting the jail failed");
    }
    let result = (|| {
        if call(Syscall::Chroot.raw(), a0(target.as_ptr() as u64)) != Some(0) {
            return Err("fixture: chroot into the jail failed");
        }
        let mut st = [0u8; 144];
        let task_dir = b"self/task/\0";
        if call(
            Syscall::Newfstatat.raw(),
            a3(proc_fd, task_dir.as_ptr() as u64, st.as_mut_ptr() as u64, 0),
        ) != Some(0)
        {
            return Err("fstatat(proc_fd, \"self/task/\") failed after chroot");
        }
        let fd_dir = b"self/fd/\0";
        let fd_dir_fd = match call(
            Syscall::Openat.raw(),
            a3(proc_fd, fd_dir.as_ptr() as u64, O_RDONLY | O_DIRECTORY, 0),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("openat(proc_fd, \"self/fd/\") failed after chroot"),
        };
        // `HasOpenDirectory`'s loop body (proc_util.cc:115): follow the
        // `/proc/self/fd/<N>` magic link for a descriptor opened before the
        // chroot. It lands on the open file — here the `/proc` directory —
        // which the new root can no longer reach by path.
        let name = alloc::format!("{}\0", proc_fd);
        let followed = call(
            Syscall::Newfstatat.raw(),
            a3(fd_dir_fd, name.as_ptr() as u64, st.as_mut_ptr() as u64, 0),
        );
        let _ = call(Syscall::Close.raw(), a0(fd_dir_fd));
        if followed != Some(0) {
            return Err("fstatat(self/fd dirfd, \"<N>\") failed after chroot");
        }
        const S_IFMT: u32 = 0o170000;
        const S_IFDIR: u32 = 0o040000;
        let mode = stat_mode(&st);
        if mode & S_IFMT != S_IFDIR {
            return Err("the followed fd link did not describe the open directory");
        }
        // Negative: "/proc" itself is gone from the new root.
        if call(
            Syscall::Newfstatat.raw(),
            a3(
                AT_FDCWD,
                proc_path.as_ptr() as u64,
                st.as_mut_ptr() as u64,
                0,
            ),
        ) == Some(0)
        {
            return Err("absolute /proc still resolves inside the new root");
        }
        Ok(())
    })();
    let _ = call(Syscall::Close.raw(), a0(proc_fd));
    crate::handlers::__test_root_dir_reset();
    const MNT_DETACH: u64 = 1 << 1;
    let _ = call(Syscall::Umount2.raw(), a1(JAIL.as_ptr() as u64, MNT_DETACH));
    result
}
fn smoke_abi_proc2_proc_dirfd_survives_chroot() -> TestResult {
    proc_dirfd_survives_chroot_into(b"/abi-procjail\0")
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_proc_dirfd_survives_chroot
);

/// The root Chromium actually picks: `ChrootToSelfFdinfo` chroots into
/// `/proc/self/fdinfo/`, an empty procfs directory, so the root is itself
/// inside the filesystem the dirfd walk has to reach.
fn smoke_abi_proc2_proc_dirfd_survives_chroot_into_fdinfo() -> TestResult {
    proc_dirfd_survives_chroot_into(b"/proc/self/fdinfo/\0")
}
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_proc_dirfd_survives_chroot_into_fdinfo
);

/// Chromium's zygote runs that sequence as pid 1 of its own PID namespace,
/// with `/proc` still the parent's mount. There `self` is the caller's pid in
/// its own namespace, so the `self/fd/` dirfd it opens after the chroot is
/// `/proc/<inner pid>/fd`, and following its `<N>` has to resolve that pid in
/// the caller's namespace (`find_task_by_vpid`). Resolved as a root-namespace
/// pid it named another process: the zygote got EACCES from the ptrace check
/// (`proc_util.cc:115`) and Chromium never started. A root-namespace process
/// at outer pid 2, the caller's inner pid, is the wrong owner it would find.
#[cfg(feature = "container")]
fn smoke_abi_proc2_proc_dirfd_survives_chroot_in_pid_ns() -> TestResult {
    const MANAGER_TASK: u64 = 0xB200;
    const MANAGER_PID: u64 = 0xB210;
    const VICTIM_TASK: u64 = 0xB201;
    const VICTIM_PID: u64 = 2; // the caller's inner pid
    with_setup(|| {
        crate::pid_ns::__test_reset();
        let register = |task: u64, pid: u64| {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, pid);
            crate::handlers::register_task_to_pid(task, pid);
            crate::handlers::register_pid_task_mapping(pid, task);
        };
        register(MANAGER_TASK, MANAGER_PID);
        register(VICTIM_TASK, VICTIM_PID);
        crate::pid_ns::unshare_pid_ns(MANAGER_TASK, MANAGER_PID);
        let saved_pidns = narf_filesystem::procfs::__test_pidns_hooks_snapshot();
        narf_filesystem::procfs::install_proc_pidns_hooks(
            crate::handlers::proc_current_outer_pid,
            crate::handlers::proc_pid_resolve,
            crate::handlers::proc_pid_report,
            crate::handlers::proc_current_tid,
        );
        let result = match crate::pid_ns::inherit_into_child(MANAGER_TASK, FAKE_TASK, FAKE_TASK) {
            Some(inner) if inner == VICTIM_PID => proc_dirfd_chroot_walk(b"/proc/self/fdinfo/\0"),
            _ => Err("fixture: the caller did not get inner pid 2"),
        };
        narf_filesystem::procfs::__test_pidns_hooks_restore(saved_pidns);
        crate::pid_ns::__test_reset();
        for task in [MANAGER_TASK, VICTIM_TASK] {
            crate::task::release_task(task);
        }
        result
    })
}
#[cfg(feature = "container")]
kernel_test_in!(
    "syscall_abi/procfd",
    smoke_abi_proc2_proc_dirfd_survives_chroot_in_pid_ns
);

/// Protection keys belong to the address space
/// (`mm->context.pkey_allocation_map`): a key one thread allocates is valid
/// for every thread sharing the mm. Keyed per thread, a sibling's
/// `pkey_mprotect` with that key was -EINVAL, which aborted every Chromium
/// child process (PartitionAlloc allocates the key on one thread and tags
/// pages from another).
fn smoke_abi_proc2_pkey_shared_across_threads() -> TestResult {
    if narf_memory::pkeys::max_keys() == 1 {
        return TestResult::Skip("the CPU has no protection keys");
    }
    with_thread_group(false, |v| {
        set_task(TG_LEADER_TASK);
        let key = match call(Syscall::PkeyAlloc.raw(), a1(0, 0)) {
            Some(k) if (1..16).contains(&k) => k as u64,
            _ => return Err("pkey_alloc on the leader failed"),
        };
        set_task(TG_THREAD_TASK);
        let tagged = call(
            Syscall::PkeyMprotect.raw(),
            a3(v.region, TG_REGION_LEN, 3, key),
        );
        let freed = call(Syscall::PkeyFree.raw(), a0(key));
        set_task(TG_LEADER_TASK);
        let refree = call(Syscall::PkeyFree.raw(), a0(key));
        if tagged != Some(0) {
            return Err("a sibling thread could not use the leader's pkey");
        }
        if freed != Some(0) {
            return Err("a sibling thread could not free the leader's pkey");
        }
        if refree != Some(EINVAL) {
            return Err("a key freed by one thread stayed allocated for another");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_proc2_pkey_shared_across_threads);

/// utime and stime are independent exact accumulators: every procfs view of
/// one task reports the same split, and runtime is exactly their sum.
#[cfg(feature = "kernel-test")]
fn smoke_proc_cpu_time_split_matches_thread_and_sched_views() -> TestResult {
    with_setup(|| {
        struct Restore;
        impl Drop for Restore {
            fn drop(&mut self) {
                crate::handlers::__test_reset_cpu_times_for(FAKE_TASK);
            }
        }
        let _restore = Restore;
        crate::handlers::__test_reset_cpu_times_for(FAKE_TASK);
        for (user_add, kernel_add, expected) in [
            (300_000_000, 100_000_000, (30, 10)),
            (0, 100_000_000, (30, 20)),
            (100_000_000, 0, (40, 20)),
            (200_000_000, 100_000_000, (60, 30)),
        ] {
            if !crate::task::__test_add_cpu_ns(FAKE_TASK, user_add, kernel_add) {
                return Err("missing CPU-accounting fixture task");
            }
            for query in [
                narf_filesystem::procfs::TaskInfoQuery::Stat,
                narf_filesystem::procfs::TaskInfoQuery::Basic,
            ] {
                let info = crate::handlers::proc_task_info(FAKE_TASK, query)
                    .ok_or("missing proc CPU fixture")?;
                if (info.utime_ticks, info.stime_ticks) != expected {
                    return Err("process proc CPU time double-counts or regresses");
                }
            }
            let thread =
                crate::handlers::proc_thread_stat(FAKE_TASK).ok_or("missing thread CPU fixture")?;
            if (thread.utime_ticks, thread.stime_ticks) != expected
                || crate::handlers::proc_sched_snapshot(FAKE_TASK).run_ns
                    != (expected.0 + expected.1) * 10_000_000
            {
                return Err("thread/sched CPU views disagree with process time");
            }
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/proc_snapshot",
    smoke_proc_cpu_time_split_matches_thread_and_sched_views
);

/// A task's `/proc/<pid>/schedstat` pcount comes from the dispatch counter:
/// noting dispatches on the fixture task moves the snapshot's third field
/// by exactly that much. Regression test for #2400: the count used to be
/// folded only by the legacy longjmp poll tail, so a live thread's pcount
/// stayed 0 and schbench divided runqueue_ns by it.
#[cfg(feature = "kernel-test")]
fn smoke_schedstat_pcount_counts_dispatches() -> TestResult {
    with_setup(|| {
        let before = crate::handlers::proc_sched_snapshot(FAKE_TASK).timeslices;
        if !crate::task::__test_note_dispatch(FAKE_TASK) {
            return Err("missing dispatch fixture task");
        }
        if !crate::task::__test_note_dispatch(FAKE_TASK) {
            return Err("missing dispatch fixture task");
        }
        let after = crate::handlers::proc_sched_snapshot(FAKE_TASK).timeslices;
        if after != before + 2 {
            return Err("schedstat pcount did not count the dispatches");
        }
        Ok(())
    })
}
#[cfg(feature = "kernel-test")]
kernel_test_in!(
    "syscall_abi/proc_snapshot",
    smoke_schedstat_pcount_counts_dispatches
);
