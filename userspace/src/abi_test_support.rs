// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Shared harness for the Linux syscall ABI conformance test groups
//! (`abi_*_tests.rs`). Gated under `linux-compat`.
//!
//! Each category module does `use crate::abi_test_support::*;` and writes
//! `smoke_abi_*` tests registered with `kernel_test_in!("syscall_abi", ..)`.
//! Every test calls [`call`] / [`call_raw`] against `kernel_syscall_entry`
//! with a crafted [`AbiCtx`], so the groups are deterministic and immune
//! to the executor (no user mode, no scheduler).
#![allow(dead_code)] // errno/flag reference table + harness helpers

use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use alloc::sync::Arc;
use narf_memory::AddressSpace;

pub use narf_capabilities::{Cap, Grant};
pub use narf_filesystem::{bootstrap_mount_authority, registry, MemFs, MountPoint, TmpFs};
pub use narf_kernel_test::{kernel_test_in, TestResult};

pub use crate::syscall::{
    kernel_syscall_entry, Syscall, SyscallArgs, SyscallReturn, SyscallTable, TrapContext,
};
pub use crate::{
    fd, install_core_syscalls, install_global, install_task_id_lookup, syscall::__test_clear_global,
};

// ── Linux errno wire values (negative, in `SyscallReturn.value`, status Ok) ──
pub use crate::errno::wire::*;

/// The pid every ABI test runs as (overridable per test via [`set_task`]).
///
/// Keep the fixture near the top of NARF's valid Linux PID range. A low fixed
/// TaskId eventually aliases a real scheduler task in the full kernel-test
/// boot; on aarch64, TaskId 99 was a live CPU-pinned task, so the ABI
/// fixture's SCHED_DEADLINE requests correctly failed Linux's full-root-domain
/// affinity check with EPERM before reaching the errno under test. The ABI
/// helpers use offsets through `FAKE_TASK + 42`, hence the 68-slot margin.
pub const FAKE_TASK: u64 = crate::PID_MAX - 68;
static TASK_SLOT: AtomicU64 = AtomicU64::new(FAKE_TASK);
/// The CPU that runs the test.
static TASK_CPU: AtomicUsize = AtomicUsize::new(0);
type TestAsLookupFn = fn() -> Option<Arc<AddressSpace>>;
static SAVED_AS_LOOKUP: narf_lib::sync::IrqSafeSpinLock<Option<TestAsLookupFn>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);
static TEST_AS: narf_lib::sync::IrqSafeSpinLock<Option<Arc<AddressSpace>>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

fn test_as_lookup() -> Option<Arc<AddressSpace>> {
    TEST_AS.lock().clone()
}

/// Give an ABI test a real, empty user address space. Most ABI tests
/// deliberately exercise the no-mm validation path; clone allocation-order
/// tests opt in here when they must reach a check that Linux performs after
/// `copy_mm()`.
pub fn install_test_address_space() -> Result<(), &'static str> {
    // SAFETY: kernel tests run after paging is enabled. `new_for_user` creates
    // an inactive user root inheriting only the kernel half.
    let address_space =
        unsafe { AddressSpace::new_for_user() }.map_err(|_| "AddressSpace::new_for_user failed")?;
    // The harness task runs in it (`mm_users`): mmget finds it alive.
    address_space.scheduler_attach_user_task();
    crate::tests::set_parent_as(&TEST_AS, Some(Arc::new(address_space)));
    crate::handlers::install_address_space_lookup(test_as_lookup);
    Ok(())
}

/// The test's task runs on the test's CPU and on no other. Were it current on
/// every CPU, each timer tick of another one would act for it too, and could
/// take an expired timer or a signal that the test was about to look at.
fn task_lookup() -> u64 {
    if narf_lib::percpu::current_cpu() == TASK_CPU.load(Ordering::Relaxed) {
        TASK_SLOT.load(Ordering::Relaxed)
    } else {
        narf_scheduler::current_task_id().raw()
    }
}

/// Override the current-task id the harness reports. Resets to
/// [`FAKE_TASK`] on the next [`setup`].
pub fn set_task(id: u64) {
    TASK_SLOT.store(id, Ordering::Relaxed);
}

/// Minimal `TrapContext`: carries args in, captures the return.
pub struct AbiCtx {
    pub args: SyscallArgs,
    pub ret: Option<SyscallReturn>,
}
impl TrapContext for AbiCtx {
    fn args(&self) -> &SyscallArgs {
        &self.args
    }
    fn set_return(&mut self, r: SyscallReturn) {
        self.ret = Some(r);
    }
    fn pending_return(&self) -> Option<SyscallReturn> {
        self.ret
    }
    fn user_rsp(&self) -> u64 {
        0
    }
    fn rip(&self) -> u64 {
        0
    }
    fn set_rip(&mut self, _rip: u64) {}
    fn redirect_to_kernel(&mut self, _rip: u64, _rsp: u64) -> bool {
        false
    }
}

/// Install the syscall table + a fake task (pid [`FAKE_TASK`]) + a fresh
/// fd table, AND initialise the real per-task kernel state subsystems
/// (signal-pending, rlimits, sched params, uid/gid, nice, umask, cwd,
/// brk, pgid/sid, wait, …) the same way the boot path does — so handler
/// SUCCESS paths are reachable and the tests cover real behavior, not
/// just the "state-missing" error branches. Call at the top of every
/// test; pair with [`teardown`].
#[inline(never)]
pub fn setup() {
    // No connection of another test holds a port of this one.
    narf_net::tcp::tw::__clear();
    // `loopback_net_init`: a network namespace has `lo` from its start, and a boot
    // registers that of the initial one. The kernel-test build never does, so that
    // a test which sends to its own host would depend on another having done it.
    if narf_net::iface::lookup_in(0, "lo").is_none() {
        narf_net::iface::register_loopback_iface();
    }
    TASK_SLOT.store(FAKE_TASK, Ordering::Relaxed);
    TASK_CPU.store(narf_lib::percpu::current_cpu(), Ordering::Relaxed);
    crate::tests::set_parent_as(&TEST_AS, None);
    // The kernel-test registry shares one image, and process/VM tests install
    // a global scheduler bridge. ABI smokes promise a no-AS baseline unless
    // their own body installs one, so save and clear that bridge explicitly
    // instead of depending on registry order.
    *SAVED_AS_LOOKUP.lock() = crate::handlers::address_space_lookup();
    crate::handlers::restore_address_space_lookup(None);
    // ABI smokes share the kernel image. A preceding CLONE_NEWNS/unshare test
    // must not leave FAKE_TASK resolving paths in its private namespace: this
    // harness promises a fresh task view to every test.
    crate::handlers::__test_mount_namespaces_reset();
    crate::handlers::__test_root_dir_reset();
    // PR_SET_MDWE is one-way (`if (current_bits && current_bits != bits)
    // return -EPERM;`), so a test that sets it would leave every later
    // mprotect in this shared kernel image refusing to grant execute.
    crate::handlers::__test_mdwe_reset();
    #[cfg(feature = "container")]
    crate::pid_ns::__test_reset();
    // UTS / NET / IPC / USER namespaces were the hole in the fresh-view
    // promise above: pid and mount namespaces were reset here, but a test
    // that called `unshare(CLONE_NEWUSER)` or `unshare(CLONE_NEWIPC)` left
    // its namespace installed for EVERY LATER TEST in the image. That is
    // not hypothetical — it cost 27 SysV IPC failures, because IPC objects
    // are looked up per-namespace, so the leaked namespace silently moved
    // every subsequent msgsnd/semop into a different world. Individual
    // tests used to call this themselves; making it part of the harness is
    // what stops the next one forgetting.
    //
    // The module is `container`-gated, so the reset must be too — the CI
    // clippy stage builds `kernel-test,cgroup-all` WITHOUT container.
    #[cfg(feature = "container")]
    crate::namespaces::__test_reset_all();
    __test_clear_global();
    fd::__test_reset();
    // The descriptor-allocation bound is a global hook; a case that lowered
    // RLIMIT_NOFILE must not leave the next one bounded by it. `setup` then
    // reinstalls it via `init_per_task_state` below, so every test still sees
    // real enforcement against the default 1024 limit.
    fd::__test_clear_nofile_limit_lookup();
    crate::posix_timer::__test_reset();
    install_task_id_lookup(task_lookup);
    // setdomainname(2)/sethostname(2) are process-global with no per-test
    // scope, and `/proc/sys/kernel/{hostname,domainname}` plus `uname(2)` all
    // resolve to these slots. A case that sets either one otherwise leaves it
    // for every later test in this shared image — which is exactly how
    // `smoke_kernel_domainname_default` came to fail after
    // `smoke_abi_creds_setdomainname_pos` ran first.
    crate::handlers::__test_hostname_reset();
    crate::handlers::__test_domainname_reset();
    // Per-pid `/proc` hooks are a process-global like the lookup above, and the
    // kernel-test build never runs the normal boot wiring that installs them.
    // A test reaching `/proc/self/<file>` therefore depends on some EARLIER
    // test having installed them (abi_fsx2's mountinfo smokes, abi_creds, ...):
    // `TASK_INFO_HOOK` stays null until one does, `task_info` returns None
    // without reaching userspace, the `/proc/<pid>` directory never
    // materialises, and every path under it fails with ENOENT. That made two
    // /proc/self smokes pass or fail purely on kernel-test registration order,
    // which shifts with unrelated code changes.
    //
    // Installing here gives every ABI test the same `/proc` view, the way this
    // harness already normalises mount namespaces, the root dir and the task-id
    // lookup. Safe to repeat: every caller in the tree installs these same
    // production functions, and the hooks have no clear path, so this can only
    // ever replace an identical value.
    narf_filesystem::procfs::install_proc_hooks(
        crate::handlers::proc_current_pid,
        crate::handlers::proc_list_pids,
        crate::handlers::proc_task_info,
    );
    narf_filesystem::procfs::install_proc_task_ops(Some(crate::proc_task::PROC_TASK_OPS));
    // Without it `/proc/<pid>/fd` has no entries.
    narf_filesystem::procfs::__test_fd_path_hook_restore(crate::handlers::fd_path_of as usize);
    // The no-AS baseline this harness promises is established above, by the
    // save-clear-restore of `address_space_lookup()`. An earlier version of this
    // file also installed a `None`-returning lookup here; upstream arrived at
    // the same fix independently and scoped it properly (restored in
    // `teardown`, so a test body that installs its own bridge still works),
    // which makes the second mechanism redundant. Two mechanisms for one
    // invariant is how invariants rot, so the duplicate is gone rather than
    // left as belt-and-braces.
    let mut t = SyscallTable::new();
    install_core_syscalls(&mut t);
    install_global(t);
    // Real per-task state (resets every test): SIGNAL_PENDING, rlimits,
    // sched params, creds, nice, umask, etc. Without this, kill/getrlimit/
    // sched_* and friends only ever hit their "uninitialised → fail" path.
    crate::handlers::init_per_task_state();
    // pid<->tid identity for FAKE_TASK so signal/wait/pid syscalls resolve.
    crate::handlers::register_task_to_pid(FAKE_TASK, FAKE_TASK);
    crate::handlers::register_pid_task_mapping(FAKE_TASK, FAKE_TASK);
    // Refcounted-task registry entry: tkill/tgkill/kill now report
    // ESRCH for tids the registry doesn't know, so the harness task
    // must exist like a real spawned task would.
    if crate::task::task_get(FAKE_TASK).is_none() {
        let _ = crate::task::Task::new_registered(FAKE_TASK, FAKE_TASK);
    }
}

#[inline(never)]
pub fn teardown() {
    fd::__test_clear_nofile_limit_lookup();
    // Signal state was the hole in the fresh-view promise `setup` makes.
    // `setup` resets it via `init_per_task_state` -> `signal_init`, so every
    // `with_setup` case starts clean — but nothing reset it on the way OUT,
    // so a case that left a signal pending handed it to whatever ran next.
    // For another `with_setup` case that is invisible (its own `setup`
    // clears it); for a case that runs BARE it is not, and the bare case
    // then fails on its predecessor's residue.
    //
    // That is not hypothetical, and it is the same shape as the namespace
    // leak documented in `setup`: `smoke_abi_signal_rt_sigqueueinfo_pos`
    // queues SIGUSR1 (signal 10 = bit 9) and never clears it, while the
    // bare `smoke_abi_signal_sigkill_pending_at_sig_bit_9` asserts bit 9 is
    // clear. Test order comes from a linker section, so which case precedes
    // which changes whenever any file in the registry changes size — adding
    // four unrelated namespace cases was enough to put them next to each
    // other and turn a latent dependency into a deterministic aarch64
    // failure. Resetting here fixes the class, not the one case.
    crate::handlers::__test_signal_reset();
    // A case that made the task the init of a pid namespace protected it from
    // signals. The task itself stays for the next case.
    crate::handlers::set_signal_unkillable(FAKE_TASK, false);
    // Nor did it exit for good in a case that ran its exit.
    let _ = crate::task::with_task_ref(FAKE_TASK, |task| {
        task.perf_exited.store(false, Ordering::SeqCst);
    });
    // Neither traced nor stopped: the task is shared by every case.
    crate::ptrace::release_process(FAKE_TASK);
    crate::jobctl::__test_reset(FAKE_TASK);
    // So do timers: they would go on raising signals in the next case, and one
    // whose signal was pending still counts as its sender. The interval timers
    // on the CPU clocks are in the harness task, which every case shares.
    crate::posix_timer::__test_reset();
    crate::posix_timer::__test_stop_cpu_itimers(FAKE_TASK);
    crate::handlers::__test_mount_namespaces_reset();
    crate::handlers::__test_root_dir_reset();
    #[cfg(feature = "container")]
    crate::pid_ns::__test_reset();
    #[cfg(feature = "container")]
    crate::namespaces::__test_reset_all();
    // Capabilities, for the same reason as everything else here: a case that
    // drops them (`drop_all_caps`, or any `capset` arm) writes a zeroed entry
    // into the per-task table, and nothing put it back. `setup` reinstalls a
    // clean credential for the next `with_setup` case, so the leak is invisible
    // between them — but a BARE case inherits it, and reads its own subject as
    // unprivileged.
    //
    // That is what made `/proc/sys/kernel/hostname` fail on aarch64 and pass on
    // x86_64: the write routes to the UTS namespace and is refused without
    // CAP_SYS_ADMIN, and only the aarch64 link order happened to put a
    // capability-dropping case before it.
    crate::handlers::__test_caps_reset();
    // A change of ids leaves the process private to root, and an exec in a user
    // namespace leaves its memory to that one.
    crate::proc_task::set_dumpable_of_image(FAKE_TASK, true);
    #[cfg(feature = "container")]
    crate::proc_task::set_mm_user_ns(FAKE_TASK, crate::namespaces::global_user());
    // Seccomp state is per task and outlives the case the same way: a case
    // that enters strict mode or installs a filter would hand the next case
    // a confined subject (PR_GET_SECCOMP != 0, and EINVAL/EBUSY on any mode
    // change).
    crate::seccomp::__test_reset_task(FAKE_TASK);
    crate::seccomp::__test_reset_task(TASK_SLOT.load(Ordering::Acquire));
    // `install_task_id_lookup` is process-global. Leave bare kernel tests on
    // the documented task-0 fallback instead of leaking FAKE_TASK into them;
    // otherwise an unrelated later test observes whatever namespaces and
    // credentials that synthetic task last held. The next ABI case installs
    // its own lookup again in `setup`.
    crate::handlers::__test_reset_task_id_lookup();
    __test_clear_global();
    fd::__test_reset();
    crate::tests::set_parent_as(&TEST_AS, None);
    crate::handlers::restore_address_space_lookup(*SAVED_AS_LOOKUP.lock());
}

/// Invoke `num` with `args`; return the result decoded as a signed Linux
/// value when the handler reported NARF `Ok`, else `None` (a non-Ok NARF
/// status — an un-Linux-ified failure shape).
pub fn call(num: u32, args: SyscallArgs) -> Option<i64> {
    let r = call_raw(num, args);
    if r.status == SyscallReturn::OK {
        Some(r.value as i64)
    } else {
        None
    }
}

/// Give a `mount(2)` call a target to graft onto.
///
/// `do_mount` resolves the target with `user_path_at` before `path_mount`
/// runs, so a target that does not exist is -ENOENT and nothing else
/// happens. On a real system the mount point exists because the rootfs
/// shipped it. The kernel-test image boots a READ-ONLY `boot-initramfs` at
/// "/" — `mkdir` on it returns `Unsupported`, exactly as on a real
/// read-only initramfs — so these cases have no way to create one
/// themselves, and `__test_ensure_mount_target` supplies the writable root a
/// real system would have pivoted to.
///
/// Hooked here rather than at each call site because the ABI fs cases build
/// their `SyscallArgs` inline: there are 47 `Syscall::Mount` sites across
/// abi_fsx/abi_fsx2, and `call_raw` is the one place they all pass through.
/// A case whose subject IS the missing target passes a path under
/// [`MOUNT_TARGET_ABSENT_PREFIX`], which is deliberately skipped.
fn ensure_mount_target_for(num: u32, args: &SyscallArgs) {
    if num != Syscall::Mount.raw() {
        return;
    }
    let ptr = args.arg1;
    if ptr == 0 {
        return;
    }
    // Use the SAME validated reader the handler uses. A raw read here faults
    // the kernel: several cases pass a deliberately bad pointer to assert
    // -EFAULT, and dereferencing it in the fixture crashed the test image
    // (QEMU exit 85) rather than failing a case.
    let Ok(path) = crate::handlers::copy_user_cstr_checked(ptr, 4096) else {
        return;
    };
    let path = path.as_str();
    if !path.starts_with('/') || path.starts_with(MOUNT_TARGET_ABSENT_PREFIX) {
        return;
    }
    let resolved = crate::handlers::apply_chroot_for_test(path);
    // `user_path_at` walks the CALLER's namespace, so that is where the
    // mount point has to be. Made in the initial namespace's view instead, a
    // target below a mount only the caller's namespace has (a tmpfs it
    // mounted after `unshare(CLONE_NEWNS)`) landed in the root filesystem
    // the two namespaces share, under that mount: invisible until the mount
    // moved or went away, and then a directory the case never made.
    narf_filesystem::__test_ensure_writable_root();
    let _ = crate::handlers::current_resolve_absolute(&resolved, |fs, _root, rel| {
        narf_filesystem::__test_make_dirs(fs, rel)
    });
}

/// Make a case's root-level mount points, and the writable root they live
/// in, before the case copies or measures the mount tree.
///
/// The writable root [`ensure_mount_target_for`] stands in for is the root a
/// real system pivoted to before anything ran, so it, and the directories
/// its image would have shipped, belong to the state a case starts from.
/// The fixture otherwise mounts that root on the first `mount(2)` of the
/// boot, wherever that falls:
///
/// - after `unshare(CLONE_NEWNS)`, which copies the caller's tree as it
///   stands (`copy_mnt_ns`): the copy keeps the read-only `boot-initramfs`
///   root, so the case's own `mkdir` in it fails;
/// - after a case's first mount listing, which then gains a mount the case
///   never made.
///
/// Either way the case passed or failed on whether an earlier case had
/// already issued a `mount(2)`.
pub fn root_mount_points(paths: &[&str]) {
    for path in paths {
        narf_filesystem::__test_ensure_mount_target(path);
    }
}

/// Mount targets under this prefix are NOT created by the fixture, so a case
/// can assert the -ENOENT a missing target produces.
pub const MOUNT_TARGET_ABSENT_PREFIX: &str = "/absent-";

/// Invoke `num` and return the raw `SyscallReturn` (for tests that need to
/// distinguish the NARF status, e.g. `InvalidOp` vs `Ok(-errno)`).
pub fn call_raw(num: u32, args: SyscallArgs) -> SyscallReturn {
    ensure_mount_target_for(num, &args);
    let mut ctx = AbiCtx { args, ret: None };
    kernel_syscall_entry(num, &mut ctx);
    ctx.ret.unwrap_or_else(|| SyscallReturn::ok(0xDEAD_u64)) // no set_return => sentinel
}

/// `AT_FDCWD` — the `*at` forms' "relative to the cwd" directory fd.
pub const AT_FDCWD: u64 = 0xffff_ffff_ffff_ff9c;

/// `AT_REMOVEDIR` — makes `unlinkat` behave as `rmdir`.
pub const AT_REMOVEDIR: u64 = 0x200;

/// Whether this architecture wires `s` at all.
///
/// The legacy path syscalls — `mkdir`, `rmdir`, `unlink`, `link`, `creat`,
/// `mknod` — exist only where the architecture opts into
/// `__ARCH_WANT_SYSCALL_DEPRECATED`. x86_64 does; arm64 does not, and its
/// `include/uapi/asm-generic/unistd.h` carries only the `*at` forms
/// (`mkdirat` 34, `unlinkat` 35, `linkat` 37, `mknodat` 33). NARF's per-arch
/// tables mirror that correctly.
///
/// `Syscall::raw()` returns `u32::MAX` for a variant with no row on this
/// arch, and dispatching that yields `InvalidOp` — which `call` reports as
/// `None`. A test that hardcodes a legacy number therefore reads a syscall
/// that does not exist as one that misbehaved, and fails on arm64 for a
/// reason that has nothing to do with what it is testing.
pub fn wired(s: Syscall) -> bool {
    s.raw() != u32::MAX
}

// ── Arg builders (the rest default to 0) ──
/// Drop the harness task to an unprivileged uid so the `ns_capable*()` arms
/// of the syscalls under test are actually reachable.
///
/// Not a test backdoor: `setresuid` away from root runs
/// `cap_emulate_setxuid` (`security/commoncap.c`), which clears the
/// permitted and effective capability sets, so this is exactly how a real
/// process drops privilege.
///
/// Lives here rather than in one test file because more than one needs it,
/// and a second copy would be a second thing to keep correct.
///
/// The self-check matters as much as the drop. The harness task starts with
/// `Caps::boot()`, and if the drop did not actually remove CAP_SETUID then
/// every assertion that follows would be satisfied by the *privileged*
/// branch and prove nothing — which is the failure mode these cases had
/// before.
pub fn drop_to_unprivileged_uid() -> Result<(), &'static str> {
    const UID: u64 = 1000;
    if call(Syscall::Setresuid.raw(), a2(UID, UID, UID)) != Some(0) {
        return Err("setresuid to an unprivileged uid should succeed while privileged");
    }
    if call(Syscall::SetUid.raw(), a0(4242)) != Some(EPERM) {
        return Err("dropping to an unprivileged uid did not clear CAP_SETUID");
    }
    Ok(())
}

/// Make the harness task unprivileged for a System V IPC permission check:
/// move its ids to `uid` AND drop the three capabilities the IPC paths
/// bypass with.
///
/// Moving the ids is not enough, and that is the whole point of the
/// capability checks: `ipcperms` bypasses the mode bits for CAP_IPC_OWNER,
/// `ipcctl_obtain_check` bypasses the ownership test for CAP_SYS_ADMIN, and
/// `shmctl_do_lock` the memlock limit for CAP_IPC_LOCK. The harness task
/// starts with `Caps::boot()`, so a case that only changed its uid would be
/// answered by the privileged branch and prove nothing.
///
/// `teardown()`/`setup()` reinstall the full set and the root ids for the
/// next case.
pub fn drop_ipc_privilege(task: u64, uid: u32) {
    const CAP_IPC_LOCK: u64 = 1 << 14;
    const CAP_IPC_OWNER: u64 = 1 << 15;
    const CAP_SYS_ADMIN: u64 = 1 << 21;
    let caps = u64::MAX & !(CAP_IPC_LOCK | CAP_IPC_OWNER | CAP_SYS_ADMIN);
    crate::handlers::__test_set_caps(task, caps, caps);
    crate::handlers::__test_set_fsids(task, uid, uid);
}

/// Undo [`drop_ipc_privilege`] mid-case: root ids and the full capability
/// set back.
///
/// A case that keeps using the object afterwards needs both. The fixtures
/// here create their sets with `IPC_CREAT` and no mode bits, and a mode-0
/// IPC object is unreadable by its OWNER too — only CAP_IPC_OWNER gets in,
/// which is exactly what `ipcperms` says and what the uid-0 bypass used to
/// hide.
pub fn restore_ipc_privilege(task: u64) {
    crate::handlers::__test_set_caps(task, u64::MAX, u64::MAX);
    crate::handlers::__test_set_fsids(task, 0, 0);
}

pub fn a0(arg0: u64) -> SyscallArgs {
    SyscallArgs {
        arg0,
        ..Default::default()
    }
}
pub fn a1(arg0: u64, arg1: u64) -> SyscallArgs {
    SyscallArgs {
        arg0,
        arg1,
        ..Default::default()
    }
}
pub fn a2(arg0: u64, arg1: u64, arg2: u64) -> SyscallArgs {
    SyscallArgs {
        arg0,
        arg1,
        arg2,
        ..Default::default()
    }
}
pub fn a3(arg0: u64, arg1: u64, arg2: u64, arg3: u64) -> SyscallArgs {
    SyscallArgs {
        arg0,
        arg1,
        arg2,
        arg3,
        ..Default::default()
    }
}

/// Five-argument form — `mount(2)` and friends.
pub fn a4(arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64) -> SyscallArgs {
    SyscallArgs {
        arg0,
        arg1,
        arg2,
        arg3,
        arg4,
        ..Default::default()
    }
}

/// Six-argument form — `sendto(2)`/`recvfrom(2)` and friends.
pub fn a5(arg0: u64, arg1: u64, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> SyscallArgs {
    SyscallArgs {
        arg0,
        arg1,
        arg2,
        arg3,
        arg4,
        arg5,
    }
}

pub fn call_open(path_ptr: u64, flags: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::OpenFile.raw(), a1(path_ptr, flags))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Openat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c, // AT_FDCWD
                arg1: path_ptr,
                arg2: flags,
                ..Default::default()
            },
        )
    }
}

pub fn call_readlink(path_ptr: u64, buf_ptr: u64, len: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Readlink.raw(), a2(path_ptr, buf_ptr, len))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Readlinkat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c, // AT_FDCWD
                arg1: path_ptr,
                arg2: buf_ptr,
                arg3: len,
                ..Default::default()
            },
        )
    }
}

pub fn call_stat(path_ptr: u64, sb_ptr: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Stat.raw(), a1(path_ptr, sb_ptr))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Newfstatat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c, // AT_FDCWD
                arg1: path_ptr,
                arg2: sb_ptr,
                arg3: 0, // flags
                ..Default::default()
            },
        )
    }
}

pub fn call_lstat(path_ptr: u64, sb_ptr: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Lstat.raw(), a1(path_ptr, sb_ptr))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Newfstatat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c, // AT_FDCWD
                arg1: path_ptr,
                arg2: sb_ptr,
                arg3: 0x100, // AT_SYMLINK_NOFOLLOW
                ..Default::default()
            },
        )
    }
}

pub fn call_dup2(oldfd: u64, newfd: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Dup2.raw(), a1(oldfd, newfd))
    }
    #[cfg(target_arch = "aarch64")]
    {
        if oldfd == newfd {
            let res = call(Syscall::Fcntl.raw(), a1(oldfd, 1));
            if res.is_some() && res.unwrap() >= 0 {
                Some(oldfd as i64)
            } else {
                Some(EBADF)
            }
        } else {
            call(Syscall::Dup3.raw(), a2(oldfd, newfd, 0))
        }
    }
}

pub fn call_symlink(target_ptr: u64, link_ptr: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Symlink.raw(), a1(target_ptr, link_ptr))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Symlinkat.raw(),
            SyscallArgs {
                arg0: target_ptr,
                arg1: 0xffffffffffffff9c,
                arg2: link_ptr,
                ..Default::default()
            },
        )
    }
}

pub fn call_mkdir(path_ptr: u64, mode: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Mkdir.raw(), a1(path_ptr, mode))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Mkdirat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c,
                arg1: path_ptr,
                arg2: mode,
                ..Default::default()
            },
        )
    }
}

pub fn call_chmod(path_ptr: u64, mode: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Chmod.raw(), a1(path_ptr, mode))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Fchmodat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c,
                arg1: path_ptr,
                arg2: mode,
                ..Default::default()
            },
        )
    }
}

pub fn call_chown(path_ptr: u64, owner: u64, group: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Chown.raw(), a2(path_ptr, owner, group))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Fchownat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c,
                arg1: path_ptr,
                arg2: owner,
                arg3: group,
                arg4: 0,
                ..Default::default()
            },
        )
    }
}

pub fn call_lchown(path_ptr: u64, owner: u64, group: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Lchown.raw(), a2(path_ptr, owner, group))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Fchownat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c,
                arg1: path_ptr,
                arg2: owner,
                arg3: group,
                arg4: 0x100,
                ..Default::default()
            },
        )
    }
}

pub fn call_access(path_ptr: u64, mode: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Access.raw(), a1(path_ptr, mode))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Faccessat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c,
                arg1: path_ptr,
                arg2: mode,
                arg3: 0,
                ..Default::default()
            },
        )
    }
}

pub fn call_utimes(path_ptr: u64, tv_ptr: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Utimes.raw(), a1(path_ptr, tv_ptr))
    }
    #[cfg(target_arch = "aarch64")]
    {
        if path_ptr == 0 {
            Some(EFAULT)
        } else {
            call(
                Syscall::Utimensat.raw(),
                SyscallArgs {
                    arg0: 0xffffffffffffff9c,
                    arg1: path_ptr,
                    arg2: tv_ptr,
                    arg3: 0,
                    ..Default::default()
                },
            )
        }
    }
}

pub fn call_utime(path_ptr: u64, utx_ptr: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Utime.raw(), a1(path_ptr, utx_ptr))
    }
    #[cfg(target_arch = "aarch64")]
    {
        if path_ptr == 0 {
            Some(EFAULT)
        } else {
            call(
                Syscall::Utimensat.raw(),
                SyscallArgs {
                    arg0: 0xffffffffffffff9c,
                    arg1: path_ptr,
                    arg2: utx_ptr,
                    arg3: 0,
                    ..Default::default()
                },
            )
        }
    }
}

pub fn call_creat(path_ptr: u64, mode: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Creat.raw(), a1(path_ptr, mode))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Openat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c, // AT_FDCWD
                arg1: path_ptr,
                arg2: 0o100 | 0o1 | 0o1000, // O_CREAT | O_WRONLY | O_TRUNC
                arg3: mode,
                ..Default::default()
            },
        )
    }
}

pub fn call_unlink(path_ptr: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Unlink.raw(), a0(path_ptr))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Unlinkat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c, // AT_FDCWD
                arg1: path_ptr,
                arg2: 0,
                ..Default::default()
            },
        )
    }
}

pub fn call_link(old_ptr: u64, new_ptr: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Link.raw(), a1(old_ptr, new_ptr))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Linkat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c,
                arg1: old_ptr,
                arg2: 0xffffffffffffff9c,
                arg3: new_ptr,
                ..Default::default()
            },
        )
    }
}

pub fn call_rename(old_ptr: u64, new_ptr: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Rename.raw(), a1(old_ptr, new_ptr))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Renameat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c, // AT_FDCWD
                arg1: old_ptr,
                arg2: 0xffffffffffffff9c, // AT_FDCWD
                arg3: new_ptr,
                ..Default::default()
            },
        )
    }
}

pub fn call_rmdir(path_ptr: u64) -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Rmdir.raw(), a0(path_ptr))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Unlinkat.raw(),
            SyscallArgs {
                arg0: 0xffffffffffffff9c, // AT_FDCWD
                arg1: path_ptr,
                arg2: 0x200, // AT_REMOVEDIR
                ..Default::default()
            },
        )
    }
}

pub fn call_getpgrp() -> Option<i64> {
    #[cfg(target_arch = "x86_64")]
    {
        call(Syscall::Getpgrp.raw(), a0(0))
    }
    #[cfg(target_arch = "aarch64")]
    {
        call(
            Syscall::Getpgid.raw(),
            SyscallArgs {
                arg0: 0,
                ..Default::default()
            },
        )
    }
}

/// Wait for deferred superblock shutdowns ([`narf_filesystem::flush_deactivations`])
/// the way the kernel-test runner has to: with executor rounds between
/// polls ([`narf_filesystem::__test_drive`]). `wait_sync` with a test's
/// user task current spins without them, and hung whenever the shutdown
/// worker sat on this CPU, which depended on what earlier tests left for
/// the executor. Gives up after 30 s so the caller's own checks report a
/// shutdown that never settles, instead of the whole run hanging.
pub fn flush_deactivations_for_test() {
    let _ = narf_filesystem::__test_flush_deactivations();
}

/// Run a test body through a type-erased box (#4035): generic
/// `body` inlined the largest test closure into `with_setup` /
/// `with_memfs` (~8.5 KiB frames). The closure now runs in its own
/// (test-excluded) frame.
#[inline(never)]
fn run_body(body: impl FnOnce() -> Result<(), &'static str>) -> Result<(), &'static str> {
    let body: alloc::boxed::Box<dyn FnOnce() -> Result<(), &'static str>> =
        alloc::boxed::Box::new(body);
    crate::handlers::with_kernel_buffers(body)
}

/// Mount a fresh MemFs (named `fs_name`) at `mount` with `seeds`, run
/// `body`, unmount + teardown. The mountpoint directory is created first,
/// as `mount(2)` needs: a mount grafted where no directory exists has no
/// mountpoint, and the dentry path walk (chroot, chdir, `..`, symlink
/// expansion) never reaches it. Directories made for it are removed after
/// the unmount, so no later test finds them. `fs_name` / `mount` are
/// `'static` because
/// `MemFs::with_seeds` takes a `&'static str` name. `body` returns
/// `Ok(())` to pass or `Err(msg)` to fail.
pub fn with_memfs(
    mount: &'static str,
    fs_name: &'static str,
    seeds: &[(&str, &[u8])],
    body: impl FnOnce() -> Result<(), &'static str>,
) -> TestResult {
    setup();
    with_mounted(mount, MemFs::with_seeds(fs_name, seeds), body)
}

/// [`with_memfs`] for files that `body` executes, which have mode 0755.
pub fn with_programs(
    mount: &'static str,
    fs_name: &'static str,
    programs: &[(&str, &[u8])],
    body: impl FnOnce() -> Result<(), &'static str>,
) -> TestResult {
    setup();
    with_mounted(mount, MemFs::with_programs(fs_name, programs), body)
}

/// The rest of [`with_memfs`], after the setup. Inlined, so that the frame of
/// a test body stays where `build/frame-budget.txt` expects it.
#[inline(always)]
fn with_mounted(
    mount: &'static str,
    fs: MemFs,
    body: impl FnOnce() -> Result<(), &'static str>,
) -> TestResult {
    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let made = narf_filesystem::__test_ensure_mount_target_tracked(mount);
    let handle = match registry().mount(&auth, mount, fs) {
        Ok(h) => h,
        Err(_) => {
            narf_filesystem::__test_remove_mount_target(&made);
            teardown();
            return TestResult::Fail("memfs mount failed");
        }
    };
    let outcome = run_body(body);
    let _ = registry().unmount(&handle, mount);
    narf_filesystem::__test_remove_mount_target(&made);
    teardown();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

/// Mount a fresh [`TmpFs`] configured with `options` (e.g. `"usrquota,size=1M"`)
/// at `mount`, run `body`, then unmount + teardown. Used by the `quotactl`
/// ABI smoke, which needs a real tmpfs superblock (disk-quota capable).
pub fn with_tmpfs(
    mount: &'static str,
    options: &str,
    body: impl FnOnce() -> Result<(), &'static str>,
) -> TestResult {
    setup();
    let auth: Cap<MountPoint, Grant> = bootstrap_mount_authority();
    let fs = match TmpFs::from_options_with_total(options, 4096, 0, 0) {
        Ok(fs) => fs,
        Err(_) => {
            teardown();
            return TestResult::Fail("tmpfs construction failed");
        }
    };
    let made = narf_filesystem::__test_ensure_mount_target_tracked(mount);
    let handle = match registry().mount(&auth, mount, fs) {
        Ok(h) => h,
        Err(_) => {
            narf_filesystem::__test_remove_mount_target(&made);
            teardown();
            return TestResult::Fail("tmpfs mount failed");
        }
    };
    let outcome = run_body(body);
    let _ = registry().unmount(&handle, mount);
    narf_filesystem::__test_remove_mount_target(&made);
    teardown();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

/// Run `body` with just the syscall table + fake task + fresh fd table
/// (no mount). Teardown is automatic.
///
/// The body runs inside [`crate::handlers::with_kernel_buffers`]. These
/// smokes have no user address space by construction — they call
/// `kernel_syscall_entry` directly and hand it pointers to kernel `.rodata`
/// string literals and kernel stack/heap scratch buffers, all of which sit
/// in the kernel half on both architectures (x86_64 links higher-half:
/// `.rodata` at 0xFFFF_FFFF_81E2_E000; aarch64 runs entirely out of
/// TTBR1). `validate_user_range` confines a real syscall's ranges to the
/// user half, so without the opt-in 339 of these smokes would EFAULT on
/// their own fixture rather than on the behaviour they test.
///
/// The opt-in is dynamically scoped and keyed on the CPU, so it covers
/// exactly this harness — not the rest of the `kernel-test` suite, not a
/// concurrent task, and it is not compiled at all outside `kernel-test`.
/// Tests whose subject *is* the boundary use [`with_setup_strict`].
pub fn with_setup(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    setup();
    let outcome = run_body(body);
    teardown();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

/// A guest with only loopback has no route to 255.255.255.255. Linux
/// v7.3 net/ipv4/{datagram.c,udp.c} looks up the route before testing
/// SO_BROADCAST, so the tests otherwise stop at ENETUNREACH. The multicast
/// leg also needs an actual lo device for the egress MTU lookup.
/// Follow the test NIC setup in github.com/hodgesds/narf
/// userspace/src/abi_udp_tests.rs at a7fe24a1c.
pub fn broadcast_devices() -> Result<BroadcastDevices, &'static str> {
    use narf_net::iface;

    let mut devices = BroadcastDevices {
        added_lo: iface::lookup_in(0, "lo").is_none(),
        ethernet: None,
    };
    if devices.added_lo {
        iface::register_loopback_iface();
    }
    if iface::primary_in(0).is_none() {
        let name = iface::try_register("abibcast%d", [2, 0, 0, 0, 0xbc, 1], |_, _| Ok(()), 0)
            .map_err(|_| "could not register the broadcast test device")?;
        iface::set_iface_ipv4_fields(&name, [192, 0, 2, 1], [0; 4]);
        devices.ethernet = Some(name);
    }
    Ok(devices)
}

pub struct BroadcastDevices {
    added_lo: bool,
    ethernet: Option<alloc::string::String>,
}

impl Drop for BroadcastDevices {
    fn drop(&mut self) {
        if let Some(name) = &self.ethernet {
            narf_net::iface::unregister(name);
        }
        if self.added_lo {
            narf_net::iface::unregister("lo");
        }
    }
}

/// [`with_setup`] **without** the kernel-buffer opt-in: the syscalls the
/// body issues see the same `validate_user_range` predicate a real user
/// task does.
///
/// Use this for any test whose subject *is* the user/kernel address
/// boundary — `abi_uaccess_tests.rs`. A test asserting that a kernel-half
/// pointer is rejected would be vacuous under `with_setup`, which opens
/// the opt-in precisely so kernel scratch buffers pass.
pub fn with_setup_strict(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    setup();
    let body: alloc::boxed::Box<dyn FnOnce() -> Result<(), &'static str>> =
        alloc::boxed::Box::new(body);
    let outcome = body();
    teardown();
    match outcome {
        Ok(()) => TestResult::Pass,
        Err(msg) => TestResult::Fail(msg),
    }
}

/// Bytes `stat`/`fstat`/`newfstatat` write: the x86_64 uapi `struct stat`
/// is 144 bytes, the asm-generic one arm64 uses is 128.
#[cfg(target_arch = "x86_64")]
pub const STAT_SIZE: usize = 144;
#[cfg(target_arch = "aarch64")]
pub const STAT_SIZE: usize = 128;

fn stat_u32_at(sb: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([sb[off], sb[off + 1], sb[off + 2], sb[off + 3]])
}

/// `st_mode` of a raw `struct stat` buffer (x86_64 @24, arm64 @16).
pub fn stat_mode(sb: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        stat_u32_at(sb, 24)
    }
    #[cfg(target_arch = "aarch64")]
    {
        stat_u32_at(sb, 16)
    }
}

/// `st_nlink` of a raw `struct stat` buffer (x86_64 u64 @16, arm64 u32 @20).
pub fn stat_nlink(sb: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        u64::from(stat_u32_at(sb, 16)) | (u64::from(stat_u32_at(sb, 20)) << 32)
    }
    #[cfg(target_arch = "aarch64")]
    {
        u64::from(stat_u32_at(sb, 20))
    }
}

/// `st_uid` of a raw `struct stat` buffer (x86_64 @28, arm64 @24).
pub fn stat_uid(sb: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        stat_u32_at(sb, 28)
    }
    #[cfg(target_arch = "aarch64")]
    {
        stat_u32_at(sb, 24)
    }
}

/// `st_gid` of a raw `struct stat` buffer (x86_64 @32, arm64 @28).
pub fn stat_gid(sb: &[u8]) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        stat_u32_at(sb, 32)
    }
    #[cfg(target_arch = "aarch64")]
    {
        stat_u32_at(sb, 28)
    }
}

/// `[st_atim, st_mtim]` of a raw `struct stat` buffer (x86_64 @72, arm64 @72).
pub fn stat_times(sb: &[u8]) -> [(i64, i64); 2] {
    let word = |off| {
        let (low, high) = (stat_u32_at(sb, off), stat_u32_at(sb, off + 4));
        (u64::from(low) | (u64::from(high) << 32)) as i64
    };
    [72, 88].map(|off| (word(off), word(off + 8)))
}

/// `st_rdev` of a raw `struct stat` buffer (x86_64 @40, arm64 @32).
pub fn stat_rdev(sb: &[u8]) -> u64 {
    #[cfg(target_arch = "x86_64")]
    let off = 40;
    #[cfg(target_arch = "aarch64")]
    let off = 32;
    u64::from(stat_u32_at(sb, off)) | (u64::from(stat_u32_at(sb, off + 4)) << 32)
}
