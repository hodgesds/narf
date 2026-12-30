// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Usermode helper — Linux `kernel/umh.c::call_usermodehelper(path, argv,
//! envp, UMH_WAIT_EXEC)`.
//!
//! Linux starts the helper from a kernel worker as a child of `kthreadd`
//! (`CLONE_PARENT`), with full root credentials, `kthreadd`'s filesystem
//! context (`init_fs`: the system root) and the initial namespaces, and
//! `UMH_WAIT_EXEC` returns once `kernel_execve` has succeeded or failed.
//! NARF mirrors that:
//!
//! - the program is resolved and loaded under PID 1's root (the installed
//!   distro root an `init=/usr/lib/systemd/systemd` boot runs in; the global root otherwise),
//!   in the initial mount namespace, with root credentials, whatever mounts,
//!   root or personality the task has that causes it ([`WalkAsKernel`]);
//! - the process has no parent, so it is reaped by the kernel when it exits,
//!   as `kthreadd`'s children are;
//! - the call returns `Ok` once the image is loaded and the task published,
//!   `Err(errno)` if it could not be: `ENOENT` for a missing program,
//!   `ENOEXEC` for one that is not a loadable executable, `ENOMEM` for want of
//!   memory, `EAGAIN` with no free pid.
//!
//! The users are `narf_power`'s orderly power-off (`run_cmd`), installed by
//! [`crate::handlers::wait_init`], the core dumper, and `request_key(2)`, which
//! waits for its program to end (`UMH_WAIT_PROC`, [`run_helper`]).

use alloc::string::String;
use core::sync::atomic::{AtomicUsize, Ordering};
use narf_lib::tcb_arena::TcbArc;

use narf_filesystem::write_count::WriteCount;
use narf_lib::sync::IrqSafeSpinLock;
use narf_lib::tcb_map::TcbChunks;

use crate::process::{load_user_process_from_path, resolve_exec_file};

const ENOENT: i32 = 2;
const EINVAL: i32 = 22;
const EAGAIN: i32 = 11;
const ENOEXEC: i32 = 8;
const ENOMEM: i32 = 12;

/// PID 1's filesystem root (`None` = the global root): the root a helper
/// runs in, as Linux's runs in `init_fs`.
fn init_root() -> Option<String> {
    let init_task = crate::handlers::pid_to_task_raw(1)?;
    crate::handlers::root_dir_of(init_task).filter(|r| r != "/")
}

/// `path` as the kernel resolves it for a task whose root is `root`.
fn rooted_path(root: Option<&str>, path: &str) -> String {
    // `kernel_execve` of a relative path resolves against the helper's cwd,
    // which is the root.
    let path = path.trim_start_matches('/');
    match root {
        Some(r) => alloc::format!("{}/{}", r.trim_end_matches('/'), path),
        None => alloc::format!("/{path}"),
    }
}

/// The tasks that are loading a helper, by task id.
static LOADING: IrqSafeSpinLock<TcbChunks<u64>> = IrqSafeSpinLock::new(TcbChunks::new());
/// Entries in [`LOADING`], written under its lock.
static LOADING_COUNT: AtomicUsize = AtomicUsize::new(0);

/// While this lives, the calling task resolves paths as the kernel does: in
/// the initial mount namespace and from its root, and a task that it makes gets
/// nothing from it. Linux loads a helper on a kworker. Here whoever caused it
/// does that, and must not be able to put a program of its own in the helper's
/// place by mounts or a root of its own.
struct WalkAsKernel(u64);

impl WalkAsKernel {
    fn new() -> Self {
        let task = crate::handlers::current_task_id();
        let mut loading = LOADING.lock();
        loading.push(task);
        LOADING_COUNT.store(loading.len(), Ordering::Release);
        Self(task)
    }
}

impl Drop for WalkAsKernel {
    fn drop(&mut self) {
        let mut loading = LOADING.lock();
        if let Some(at) = loading.iter().position(|&task| task == self.0) {
            loading.swap_remove(at);
        }
        LOADING_COUNT.store(loading.len(), Ordering::Release);
    }
}

/// Whether `task` is the calling task and is loading a helper
/// ([`WalkAsKernel`]). To everybody else it has the mounts and the root that it
/// always had.
pub(crate) fn walks_as_kernel(task: u64) -> bool {
    LOADING_COUNT.load(Ordering::Acquire) != 0
        && task == crate::handlers::current_task_id()
        && LOADING.lock().contains(&task)
}

/// Resolve and load `argv[0]` under `root` without publishing a task: the
/// part of the helper that can fail. The caller owns the returned process
/// (and its pid).
pub(crate) fn load_helper(
    argv: &[&str],
    envp: &[&str],
    root: Option<&str>,
) -> Result<crate::UserProcess, i32> {
    let program = argv.first().ok_or(ENOENT)?;
    let path = rooted_path(root, program);
    // The ELF interpreter too comes from there, and not from the caller's root.
    let root = Some(root.unwrap_or("/"));
    let _kernel = WalkAsKernel::new();
    if resolve_exec_file(&path).is_none() {
        return Err(ENOENT);
    }
    let pid = crate::alloc_pid();
    if pid == crate::ProcessId::KERNEL {
        return Err(EAGAIN);
    }
    // SAFETY: called from task context after boot: the loader's identity
    // mapping and frame allocator are live, as for every execve.
    match unsafe { load_user_process_from_path(&path, argv, envp, &[], root, pid) } {
        Ok(p) => Ok(p),
        Err(e) => {
            crate::release_pid(pid);
            Err(if e.is_out_of_memory() {
                ENOMEM
            } else {
                ENOEXEC
            })
        }
    }
}

/// `do_open_execat` -> `exe_file_deny_write_access`: the helper at the host path
/// `path` does not run while it is open for writing (`ETXTBSY`), and is not opened for
/// writing while this is held. A helper that is not there is told by the load.
#[inline(never)]
fn keep_from_writers(path: &str) -> Result<Option<TcbArc<WriteCount>>, i32> {
    let path = crate::handlers::resolve_vfs_symlink_path(path, true)
        .unwrap_or_else(|| alloc::string::String::from(path));
    let Some((file, _)) = resolve_exec_file(&path) else {
        return Ok(None);
    };
    let active = crate::handlers::mount_active_at(crate::handlers::current_task_id(), &path);
    crate::fd::deny_write_access(&file, active.as_deref()).map_err(|errno| errno as i32)
}

/// `call_usermodehelper(argv[0], argv, envp, UMH_WAIT_EXEC)`: start the
/// helper and return once it runs. The [`narf_power::orderly::UsermodeHelper`]
/// installed into the power crate.
/// A helper loaded and prepared but not yet spawned: the caller may still
/// install file descriptors before `spawn` publishes the task. Dropping
/// it without spawning releases the pid, as the old error paths did.
pub(crate) struct PreparedHelper {
    pending: Option<crate::user_task::PendingUserProcess>,
    pid: Option<crate::ProcessId>,
}

impl PreparedHelper {
    pub(crate) fn pid(&self) -> crate::ProcessId {
        self.pid.expect("prepared helper")
    }

    pub(crate) fn task_id(&self) -> narf_scheduler::TaskId {
        self.pending.as_ref().expect("prepared helper").task_id()
    }

    /// Publish the helper and start it running.
    pub(crate) fn spawn(mut self) -> narf_scheduler::TaskId {
        let pending = self.pending.take().expect("prepared helper");
        let _pid = self.pid.take().expect("prepared helper");
        let tid = pending.task_id();
        pending.spawn();
        tid
    }
}

impl Drop for PreparedHelper {
    fn drop(&mut self) {
        // Abandoned before spawn (a setup step failed): the pending task was
        // never published, so release its pid. `spawn` takes both fields,
        // so a spawned helper never runs this.
        if let Some(pid) = self.pid.take() {
            crate::release_pid(pid);
        }
    }
}

/// Load `argv[0]` and prepare it as a usermode helper without spawning it,
/// so the caller can install file descriptors before the task runs.
/// `stdin` becomes fd 0 and `pidfd` fd 3 (`COREDUMP_PIDFD_NUMBER`) when
/// present; both are installed before the task is published, so the helper
/// can never observe a half-built table. Fds 1/2 are closed in that setup,
/// matching Linux `umh_coredump_setup`, which installs only the pipe and
/// the pidfd — no `/dev/null` for stdout/stderr. When `limit_core` is set, the helper's
/// `RLIMIT_CORE` is set to `{1, 1}` before spawn (Linux `umh_coredump_setup`):
/// a helper that crashes while dumping is skipped by the `cprm.limit == 1`
/// recursion guard instead of recursing.
pub(crate) fn prepare_helper(
    argv: &[&str],
    envp: &[&str],
    stdin: Option<TcbArc<dyn narf_filesystem::FileOps>>,
    pidfd: Option<TcbArc<dyn narf_filesystem::FileOps>>,
    limit_core: bool,
) -> Result<PreparedHelper, i32> {
    use core::fmt::Write as _;
    prepare_quietly(argv, envp, stdin, pidfd, limit_core).inspect_err(|e| {
        let _ = writeln!(
            narf_console::Writer,
            "umh: could not start {}: errno {e}",
            argv.first().copied().unwrap_or("")
        );
    })
}

/// [`prepare_helper`] without a line on the console when there is no such
/// program, for a helper that any user can ask for.
fn prepare_quietly(
    argv: &[&str],
    envp: &[&str],
    stdin: Option<TcbArc<dyn narf_filesystem::FileOps>>,
    pidfd: Option<TcbArc<dyn narf_filesystem::FileOps>>,
    limit_core: bool,
) -> Result<PreparedHelper, i32> {
    let _kernel = WalkAsKernel::new();
    let root = init_root();
    // Until `set_proc_exe_at` has it for as long as the helper runs.
    let program = argv.first().ok_or(ENOENT)?;
    let _run = keep_from_writers(&rooted_path(root.as_deref(), program))?;
    let process = load_helper(argv, envp, root.as_deref())?;
    let pid = process.pid;
    let pending = crate::user_task::prepare_user_process_initial(
        process,
        narf_scheduler::TaskSpec::user_task(),
    );
    let tid = pending.task_id();
    if let Some(r) = root.as_deref() {
        if !crate::handlers::install_root_dir(tid.raw(), r) {
            drop(pending);
            crate::release_pid(pid);
            return Err(ENOENT);
        }
    }
    crate::handlers::register_pid_task_mapping(pid.raw(), tid.raw());
    #[cfg(feature = "cgroup")]
    narf_filesystem::cgroupfs::attach_to_root(pid.raw());
    crate::handlers::set_proc_exe_at(tid.raw(), &rooted_path(root.as_deref(), argv[0]));
    crate::handlers::set_proc_argv(tid.raw(), argv);
    crate::handlers::set_proc_environ(tid.raw(), envp);
    let comm = argv[0].rsplit('/').next().unwrap_or(argv[0]);
    crate::handlers::set_proc_comm(tid.raw(), comm);
    if stdin.is_some() || pidfd.is_some() {
        let _ = crate::fd::with_table(tid.raw(), |t| {
            if let Some(stdin) = stdin {
                t.set(
                    0,
                    crate::fd::FdEntry {
                        ops: stdin,
                        offset: 0,
                        flags: 0,
                        status_flags: crate::fd::O_RDONLY,
                    },
                );
            }
            if let Some(pidfd) = pidfd {
                t.set(
                    3,
                    crate::fd::FdEntry {
                        ops: pidfd,
                        offset: 0,
                        flags: 0,
                        status_flags: crate::fd::O_RDONLY,
                    },
                );
            }
            // Linux `umh_coredump_setup` installs only the pipe (fd 0) and
            // the pidfd (fd 3): stdout and stderr stay closed, with no
            // `/dev/null` opened for them. `with_table` seeded this fresh
            // table with console stdio, so remove fds 1/2 explicitly.
            t.close(1);
            t.close(2);
        });
    }
    if limit_core {
        crate::handlers::set_core_limit_one(tid.raw());
    }
    Ok(PreparedHelper {
        pending: Some(pending),
        pid: Some(pid),
    })
}

/// Spawn a usermode helper with a pipe read end as its stdin and, when
/// present, a pidfd at fd 3 (Linux `coredump_pipe`): the caller is the core
/// dumper, the helper is the `core_pattern` program, and the dump is its
/// stdin. The helper runs with `RLIMIT_CORE` `{1, 1}` (the recursion
/// guard). Returns `Ok(())` once the helper is spawned; the dump itself is
/// the caller's job.
pub(crate) fn spawn_helper_with_stdio(
    argv: &[&str],
    envp: &[&str],
    stdin: Option<TcbArc<dyn narf_filesystem::FileOps>>,
    pidfd: Option<TcbArc<dyn narf_filesystem::FileOps>>,
) -> Result<(), i32> {
    if argv.is_empty() {
        return Err(EINVAL);
    }
    let helper = prepare_helper(argv, envp, stdin, pidfd, true)?;
    helper.spawn();
    Ok(())
}

/// `call_usermodehelper_exec(.., UMH_WAIT_PROC)`: run the helper and return
/// when it has ended, however it did. `init` gets its task before that runs.
/// Nothing interrupts the wait, as in Linux.
pub(crate) fn run_helper(argv: &[&str], envp: &[&str], init: impl FnOnce(u64)) -> Result<(), i32> {
    let helper = prepare_quietly(argv, envp, None, None, false)?;
    let pid = helper.pid().raw();
    let task = helper.task_id().raw();
    init(task);
    // Before the helper runs: afterwards its pid could be another's already.
    let ended = crate::pidfd::mint_for(pid, task, true);
    let waiter = crate::handlers::current_task_id();
    helper.spawn();
    let waited = crate::user_task::own_stack_wait(
        true,
        || ended.exited.load(Ordering::Acquire),
        |waker| {
            let _ = ended.readiness.arm(waiter, narf_filesystem::POLL_IN, waker);
        },
    );
    ended.readiness.disarm(waiter);
    // Only a system-call test has no stack to sleep on.
    if waited {
        Ok(())
    } else {
        Err(EAGAIN)
    }
}

pub fn call_usermodehelper_exec(argv: &[&str], envp: &[&str]) -> Result<(), i32> {
    use core::fmt::Write as _;
    let helper = prepare_helper(argv, envp, None, None, false)?;
    let pid = helper.pid();
    helper.spawn();
    let _ = writeln!(
        narf_console::Writer,
        "umh: started {} pid={}",
        argv[0],
        pid.raw()
    );
    Ok(())
}

#[cfg(feature = "kernel-test")]
mod tests {
    use crate::abi_test_support::with_memfs;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// A minimal static executable: `exit_group(0)`.
    fn exit_elf() -> alloc::vec::Vec<u8> {
        #[cfg(target_arch = "x86_64")]
        const CODE: &[u8] = &[
            0xb8, 0xe7, 0x00, 0x00, 0x00, // mov eax, 231
            0x31, 0xff, // xor edi, edi
            0x0f, 0x05, // syscall
        ];
        #[cfg(target_arch = "x86_64")]
        const MACHINE: u16 = 62;
        #[cfg(target_arch = "aarch64")]
        const CODE: &[u8] = &[
            0xa8, 0x0b, 0x80, 0xd2, // mov x8, #94
            0x00, 0x00, 0x80, 0xd2, // mov x0, #0
            0x01, 0x00, 0x00, 0xd4, // svc #0
        ];
        #[cfg(target_arch = "aarch64")]
        const MACHINE: u16 = 183;
        const VA: u64 = 0x40_0000;
        let mut b = alloc::vec![0u8; 0x1000 + CODE.len()];
        b[..16].copy_from_slice(&[0x7F, b'E', b'L', b'F', 2, 1, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        b[0x10..0x12].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
        b[0x12..0x14].copy_from_slice(&MACHINE.to_le_bytes());
        b[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        b[0x18..0x20].copy_from_slice(&(VA + 0x1000).to_le_bytes()); // e_entry
        b[0x20..0x28].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        b[0x34..0x36].copy_from_slice(&64u16.to_le_bytes());
        b[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        b[0x38..0x3A].copy_from_slice(&1u16.to_le_bytes()); // e_phnum
        let ph = 64usize;
        let len = b.len() as u64;
        b[ph..ph + 4].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        b[ph + 4..ph + 8].copy_from_slice(&5u32.to_le_bytes()); // R|X
        b[ph + 0x08..ph + 0x10].copy_from_slice(&0u64.to_le_bytes()); // p_offset
        b[ph + 0x10..ph + 0x18].copy_from_slice(&VA.to_le_bytes());
        b[ph + 0x18..ph + 0x20].copy_from_slice(&VA.to_le_bytes());
        b[ph + 0x20..ph + 0x28].copy_from_slice(&len.to_le_bytes()); // p_filesz
        b[ph + 0x28..ph + 0x30].copy_from_slice(&len.to_le_bytes()); // p_memsz
        b[ph + 0x30..ph + 0x38].copy_from_slice(&0x1000u64.to_le_bytes());
        b[0x1000..].copy_from_slice(CODE);
        b
    }

    /// The helper resolves its program under PID 1's root, as Linux's runs
    /// in `init_fs`: `/sbin/poweroff` in a root at `/umh-root` is
    /// `/umh-root/sbin/poweroff`. A missing program is `ENOENT` and a file
    /// that is not an executable `ENOEXEC` — the failures that send a forced
    /// orderly power-off to its emergency fallback.
    fn smoke_umh_resolves_under_init_root() -> TestResult {
        let elf = exit_elf();
        with_memfs(
            "/umh-root",
            "umh-root",
            &[("poweroff", &elf), ("notelf", b"#!nothing here\n")],
            || {
                let envp = narf_power::orderly::HELPER_ENVP;
                let loaded = super::load_helper(&["/poweroff"], &envp, Some("/umh-root"));
                let ok = match loaded {
                    Ok(p) => {
                        let pid = p.pid;
                        drop(p);
                        crate::release_pid(pid);
                        true
                    }
                    Err(_) => false,
                };
                if !ok {
                    return Err("an executable under the init root did not load");
                }
                // The same name outside the root does not exist.
                if super::load_helper(&["/poweroff"], &envp, None).err() != Some(super::ENOENT) {
                    return Err("the helper resolved outside the init root");
                }
                if super::load_helper(&["/missing"], &envp, Some("/umh-root")).err()
                    != Some(super::ENOENT)
                {
                    return Err("a missing helper must be ENOENT");
                }
                if super::load_helper(&["/notelf"], &envp, Some("/umh-root")).err()
                    != Some(super::ENOEXEC)
                {
                    return Err("a non-executable helper must be ENOEXEC");
                }
                if super::load_helper(&[], &envp, Some("/umh-root")).err() != Some(super::ENOENT) {
                    return Err("an empty argv must be ENOENT");
                }
                Ok(())
            },
        )
    }
    kernel_test_in!("userspace/umh", smoke_umh_resolves_under_init_root);

    /// A helper runs as root, so the mounts of whoever makes the kernel start
    /// it have no say in which program that is.
    fn smoke_umh_ignores_the_callers_mounts() -> TestResult {
        use crate::handlers::{
            clear_current_mount_namespace_for_test, current_mount_namespace, current_task_id,
            install_mount_namespace,
        };
        // The caller's mounts from before `/umh-root` was one.
        let theirs = narf_filesystem::MountNamespace::snapshot_global_owned_by(None);
        let elf = exit_elf();
        with_memfs("/umh-root", "umh-root", &[("poweroff", &elf)], || {
            install_mount_namespace(current_task_id(), theirs);
            let envp = narf_power::orderly::HELPER_ENVP;
            let to_caller = super::resolve_exec_file("/umh-root/poweroff").is_some();
            let loaded = super::load_helper(&["/poweroff"], &envp, Some("/umh-root"));
            let still_theirs = current_mount_namespace().is_some();
            clear_current_mount_namespace_for_test();
            if to_caller {
                return Err("the caller's mounts have the program, so this shows nothing");
            }
            let process = loaded.map_err(|_| "the helper came from the caller's mounts")?;
            let pid = process.pid;
            drop(process);
            crate::release_pid(pid);
            if !still_theirs {
                return Err("the caller lost its mount namespace");
            }
            Ok(())
        })
    }
    kernel_test_in!("userspace/umh", smoke_umh_ignores_the_callers_mounts);

    /// `ETXTBSY` for a helper that somebody has open for writing.
    fn smoke_umh_written_helper_does_not_run() -> TestResult {
        let elf = exit_elf();
        with_memfs("/umh-root", "umh-root", &[("poweroff", &elf)], || {
            let path = "/umh-root/poweroff";
            let task = crate::handlers::current_task_id();
            let (file, _) = super::resolve_exec_file(path).ok_or("fixture: no helper")?;
            let active = crate::handlers::mount_active_at(task, path);
            let writer = crate::fd::get_write_access(&file, active.as_deref());
            let written = super::keep_from_writers(path).err();
            drop(writer);
            let run = super::keep_from_writers(path);
            let writer = crate::fd::get_write_access(&file, active.as_deref()).err();
            if written != Some(crate::errno::ETXTBSY as i32) {
                return Err("a helper that is written to was let run");
            }
            if !matches!(run, Ok(Some(_))) || writer != Some(crate::errno::ETXTBSY) {
                return Err("a helper that starts was opened for writing");
            }
            Ok(())
        })
    }
    kernel_test_in!("userspace/umh", smoke_umh_written_helper_does_not_run);

    /// `wait_init` installs this helper into the power crate: without it the
    /// orderly power-off cannot run the poweroff command and a power-button
    /// press with no logind would do nothing.
    fn smoke_umh_installed_by_wait_init() -> TestResult {
        crate::handlers::wait_init();
        let installed = narf_power::orderly::__swap_usermode_helper_for_test(None);
        if let Some(h) = installed {
            narf_power::orderly::install_usermode_helper(h);
        }
        let expected: narf_power::orderly::UsermodeHelper = super::call_usermodehelper_exec;
        if installed.map(|h| h as usize) != Some(expected as usize) {
            return TestResult::Fail("wait_init did not install the usermode helper");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace/umh", smoke_umh_installed_by_wait_init);

    /// `prepare_helper` installs the pipe read end as fd 0 and the pidfd as
    /// fd 3 before the task is published, leaves fds 1/2 closed, and sets
    /// the helper's `RLIMIT_CORE` to {1, 1} (the recursion guard) — all
    /// without spawning. Dropping it releases the pid.
    fn smoke_prepare_helper_installs_stdio_pidfd_and_limit() -> TestResult {
        let elf = exit_elf();
        with_memfs(
            "/umh-root",
            "umh-root",
            &[("coredump-helper", &elf)],
            || {
                let (rd, _wr) = crate::pipe::pipe_pair();
                let pidfd = narf_lib::tcb_arena::TcbArc::new(crate::pidfd::PidFdFile::new(
                    crate::pidfd::mint_for(4242, 0, true),
                ));
                let rd_dyn: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FileOps> = rd.clone();
                let pidfd_dyn: narf_lib::tcb_arena::TcbArc<dyn narf_filesystem::FileOps> =
                    pidfd.clone();
                let helper = match super::prepare_helper(
                    &["/umh-root/coredump-helper"],
                    &[],
                    Some(rd_dyn.clone()),
                    Some(pidfd_dyn.clone()),
                    true,
                ) {
                    Ok(h) => h,
                    Err(_) => return Err("a helper under the init root did not prepare"),
                };
                let tid = helper.task_id().raw();
                let fd0 = crate::fd::lookup(tid, 0).ok_or("fd 0 was not installed")?;
                if !narf_lib::tcb_arena::TcbArc::ptr_eq(&fd0.ops, &rd_dyn) {
                    return Err("fd 0 is not the pipe read end");
                }
                let fd3 = crate::fd::lookup(tid, 3).ok_or("fd 3 was not installed")?;
                if !narf_lib::tcb_arena::TcbArc::ptr_eq(&fd3.ops, &pidfd_dyn) {
                    return Err("fd 3 is not the pidfd");
                }
                if crate::fd::lookup(tid, 1).is_some() || crate::fd::lookup(tid, 2).is_some() {
                    return Err("helper fds 1/2 must stay closed");
                }
                if crate::handlers::coredump_limit(tid) != 1 {
                    return Err("helper RLIMIT_CORE was not set to 1");
                }
                drop(helper);
                Ok(())
            },
        )
    }
    kernel_test_in!(
        "userspace/umh",
        smoke_prepare_helper_installs_stdio_pidfd_and_limit
    );
}
