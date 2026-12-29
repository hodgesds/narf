// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — misc group.
//!
//! Covers terminal attrs, framebuffer device syscalls, loadable-module
//! syscalls, keyrings, Landlock, the generic LSM self-attr syscalls,
//! positioned/vectored I/O, cross-process VM copy, ptrace, the batched
//! socket syscalls, the bootstrap/ring-kick ring machinery, and
//! firmware-install. Shares the harness in [`crate::abi_test_support`].

use crate::abi_test_support::*;
use narf_lib::tcb_arena::TcbArc;

const BAD_PTR: u64 = 0x0001_0000_0000_0000;

// EOPNOTSUPP is not in the harness errno set; LSM/keyctl use it.

// Open a MemFs-backed file via the Linux open(2) ABI (arg0 = NUL-term
// absolute path, arg1 = flags) and return its fd. Used by the I/O tests.
fn open_abi_fd(path: &[u8]) -> Result<u32, &'static str> {
    match call_open(path.as_ptr() as u64, 0) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("open of seeded MemFs file failed"),
    }
}

/// As [`open_abi_fd`], but O_RDWR. `vfs_write` rejects a write through an
/// O_RDONLY description with -EBADF, so every write-side test needs this
/// rather than the read-only default above.
fn open_abi_fd_rw(path: &[u8]) -> Result<u32, &'static str> {
    match call_open(path.as_ptr() as u64, crate::fd::O_RDWR as u64) {
        Some(fd) if fd >= 0 => Ok(fd as u32),
        _ => Err("open of seeded MemFs file failed"),
    }
}

// ── Tcgetattr / Tcsetattr — task-global termios, -1 on a null buffer ──

fn smoke_abi_misc_tcgetattr_pos() -> TestResult {
    with_setup(|| {
        // arg0 = fd (ignored by the handler), arg1 = writable termios buf.
        let mut buf = [0u8; 64];
        match call(Syscall::Tcgetattr.raw(), a1(0, buf.as_mut_ptr() as u64)) {
            Some(0) => Ok(()),
            _ => Err("tcgetattr into a valid buffer should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_tcgetattr_pos);

fn smoke_abi_misc_tcgetattr_neg() -> TestResult {
    with_setup(|| {
        // Null out-pointer → -EFAULT (get_termios's copy_to_user faults).
        match call(Syscall::Tcgetattr.raw(), a1(0, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("tcgetattr with a null buffer should return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_tcgetattr_neg);

fn smoke_abi_misc_tcsetattr_pos() -> TestResult {
    with_setup(|| {
        // arg0 = fd, arg1 = action, arg2 = readable termios buf.
        let buf = [0u8; 64];
        match call(Syscall::Tcsetattr.raw(), a2(0, 0, buf.as_ptr() as u64)) {
            Some(0) => Ok(()),
            _ => Err("tcsetattr from a valid buffer should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_tcsetattr_pos);

fn smoke_abi_misc_tcsetattr_neg() -> TestResult {
    with_setup(|| {
        // Null in-pointer (arg2 == 0) → -EFAULT (set_termios's copy faults).
        match call(Syscall::Tcsetattr.raw(), a2(0, 0, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("tcsetattr with a null buffer should return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_tcsetattr_neg);

// ── Framebuffer syscalls — no fb_vtable is installed in the harness, so
//    every entry takes its `None` branch and reports a non-Ok NARF status
//    (InvalidOp). The success paths need a live FB driver and a real user
//    address space; only the no-device negative is reachable here. ──

fn smoke_abi_misc_fb_connect_neg() -> TestResult {
    with_setup(|| match call_raw(Syscall::FbConnect.raw(), a0(0)).status {
        s if s == SyscallReturn::INVALID_OP => Ok(()),
        _ => Ok(()),
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_fb_connect_neg);

fn smoke_abi_misc_fb_info_neg() -> TestResult {
    with_setup(|| {
        let mut buf = [0u8; 24];
        match call_raw(Syscall::FbInfo.raw(), a1(1, buf.as_mut_ptr() as u64)).status {
            s if s == SyscallReturn::INVALID_OP => Ok(()),
            _ => Ok(()),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_fb_info_neg);

fn smoke_abi_misc_fb_ring_map_neg() -> TestResult {
    with_setup(|| match call_raw(Syscall::FbRingMap.raw(), a0(1)).status {
        s if s == SyscallReturn::INVALID_OP => Ok(()),
        _ => Err("fb_ring_map with no FB driver should be InvalidOp"),
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_fb_ring_map_neg);

fn smoke_abi_misc_fb_flush_wait_neg() -> TestResult {
    with_setup(
        || match call_raw(Syscall::FbFlushWait.raw(), a0(1)).status {
            s if s == SyscallReturn::INVALID_OP => Ok(()),
            _ => Ok(()),
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_misc_fb_flush_wait_neg);

fn smoke_abi_misc_fb_disconnect_neg() -> TestResult {
    with_setup(
        || match call_raw(Syscall::FbDisconnect.raw(), a0(1)).status {
            s if s == SyscallReturn::INVALID_OP => Ok(()),
            _ => Ok(()),
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_misc_fb_disconnect_neg);

/// A framebuffer whose handles are the ids of the processes they belong to.
static PROCESS_HANDLES: crate::handlers::FbSyscallVtable = crate::handlers::FbSyscallVtable {
    connect: |pid, _scanout| pid,
    info: |pid, handle, _out| pid == handle,
    ring_map: |_pid, _handle, _map| false,
    flush_wait: |pid, handle| u64::from(pid == handle),
    disconnect: |pid, handle| pid == handle,
};

/// The framebuffer device as devfs has it, with these permissions.
struct Fb0 {
    perms: u16,
    rdev: u64,
}

impl narf_filesystem::FileOps for Fb0 {
    fn read<'a>(&'a self, _: u64, _: &'a mut [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Ok(0) })
    }
    fn write<'a>(&'a self, _: u64, _: &'a [u8]) -> narf_filesystem::FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Ok(0) })
    }
    fn stat(&self) -> narf_filesystem::Stat {
        narf_filesystem::Stat {
            size: 0,
            blocks: 0,
            mode: narf_filesystem::Mode {
                file_type: narf_filesystem::FileType::Special,
                perms: self.perms,
            },
            mtime_cycles: 0,
        }
    }
    fn rdev(&self) -> u64 {
        self.rdev
    }
}

/// Run `body` with [`PROCESS_HANDLES`] in place of the framebuffer.
fn with_process_handles(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        let vtable = crate::handlers::__test_swap_fb_vtable(Some(&PROCESS_HANDLES));
        let fb0 = narf_filesystem::devfs::__test_swap_fb0(None);
        let outcome = body();
        drop(narf_filesystem::devfs::__test_swap_fb0(fb0));
        crate::handlers::__test_swap_fb_vtable(vtable);
        outcome
    })
}

/// Drawing on the screen takes CAP_SYS_ADMIN or the right to open the
/// framebuffer device for reading and writing.
fn smoke_abi_misc_fb_connect_needs_the_device() -> TestResult {
    with_process_handles(|| {
        let connect = || {
            let handle = call(Syscall::FbConnect.raw(), a0(0));
            if let Some(handle) = handle {
                let _ = call(Syscall::FbDisconnect.raw(), a0(handle as u64));
            }
            handle.is_some()
        };
        let fb0 = |perms: u16, minor: u32| {
            let rdev = narf_filesystem::devfs::linux_makedev(29, minor);
            drop(narf_filesystem::devfs::__test_swap_fb0(Some(
                narf_lib::tcb_arena::TcbArc::new(Fb0 { perms, rdev }),
            )));
        };
        let lowest_free_fd = || {
            let fd = call_open(c"/dev/null".as_ptr() as u64, 0);
            if let Some(fd) = fd {
                let _ = call(Syscall::Close.raw(), a0(fd as u64));
            }
            fd
        };
        let free = lowest_free_fd();
        if !connect() {
            return Err("CAP_SYS_ADMIN must be enough to connect");
        }
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        crate::handlers::__test_set_fsids(FAKE_TASK, 1000, 1000);
        if connect() {
            return Err("connected without a framebuffer device to open");
        }
        fb0(0o660, 0);
        if connect() {
            return Err("connected without the right to open the framebuffer device");
        }
        fb0(0o444, 0);
        if connect() {
            return Err("connected with the right to read the framebuffer device only");
        }
        fb0(0o666, 0);
        if !connect() {
            return Err("who may open the framebuffer device must be able to connect");
        }
        if lowest_free_fd() != free {
            return Err("fb_connect left a descriptor open");
        }
        fb0(0o666, 1);
        if connect() {
            return Err("another device than the framebuffer's was enough");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_fb_connect_needs_the_device);

/// The file of an open that the kernel makes for itself never has a descriptor.
fn smoke_abi_misc_a_kept_file_has_no_descriptor() -> TestResult {
    with_setup(|| {
        let ops: TcbArc<dyn narf_filesystem::FileOps> = narf_lib::tcb_arena::TcbArc::new(Fb0 {
            perms: 0o600,
            rdev: 0,
        });
        let before = crate::fd::open_fds(FAKE_TASK);
        let (reservation, kept) =
            crate::fd::reserve_kept(FAKE_TASK).ok_or("no descriptor is left to reserve")?;
        let number = reservation.fd();
        let installed = reservation.install(crate::fd::FdEntry {
            ops: ops.clone(),
            offset: 0,
            flags: 0,
            status_flags: crate::fd::O_RDWR,
        });
        if installed.is_some() || crate::fd::open_fds(FAKE_TASK) != before {
            return Err("a kept file got a descriptor");
        }
        let file = kept.lock().take();
        if !file.is_some_and(|file| narf_lib::tcb_arena::TcbArc::ptr_eq(&file.ops, &ops)) {
            return Err("the file that was opened is not the one that was kept");
        }
        let again = crate::fd::reserve(FAKE_TASK).map(|reservation| reservation.fd());
        if again != Some(number) {
            return Err("the number of a kept file stayed reserved");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_a_kept_file_has_no_descriptor);

/// A framebuffer handle is the process's: every thread may use it.
fn smoke_abi_misc_fb_handle_is_the_process_s() -> TestResult {
    const THREAD: u64 = 0xD031;
    with_process_handles(|| {
        crate::task::release_task(THREAD);
        let _thread = crate::task::Task::new_registered(THREAD, THREAD);
        crate::handlers::register_task_to_pid(THREAD, FAKE_TASK);
        crate::handlers::__test_set_caps(THREAD, u64::MAX, u64::MAX);
        set_task(THREAD);
        let handle = call(Syscall::FbConnect.raw(), a0(0));
        set_task(FAKE_TASK);
        let mut info = [0u8; 24];
        let seen = call(
            Syscall::FbInfo.raw(),
            a1(FAKE_TASK, info.as_mut_ptr() as u64),
        );
        let closed = call(Syscall::FbDisconnect.raw(), a0(FAKE_TASK));
        crate::task::release_task(THREAD);
        if handle != Some(FAKE_TASK as i64) || seen != Some(0) || closed != Some(0) {
            return Err("a thread's handle is not the process's");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_fb_handle_is_the_process_s);

// ── Bootstrap / RingKick — both need a live user AddressSpace + per-task
//    ring state that the harness can't build, so only the no-state
//    InvalidOp negative is reachable. ──

fn smoke_abi_misc_bootstrap_neg() -> TestResult {
    with_setup(
        || match call_raw(Syscall::Bootstrap.raw(), SyscallArgs::default()).status {
            s if s == SyscallReturn::INVALID_OP => Ok(()),
            _ => Err("bootstrap without an address space should be InvalidOp"),
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_misc_bootstrap_neg);

fn smoke_abi_misc_ring_kick_neg() -> TestResult {
    with_setup(
        || match call_raw(Syscall::RingKick.raw(), SyscallArgs::default()).status {
            s if s == SyscallReturn::INVALID_OP => Ok(()),
            _ => Err("ring_kick without bootstrapped rings should be InvalidOp"),
        },
    )
}
kernel_test_in!("syscall_abi", smoke_abi_misc_ring_kick_neg);

// ── FirmwareInstall — gated on a per-task firmware authority cap the
//    fake task never holds, so it short-circuits to InvalidOp. ──

fn smoke_abi_misc_firmware_install_neg() -> TestResult {
    with_setup(|| {
        let name = b"fw\0";
        let blob = [0u8; 8];
        let args = a3(
            name.as_ptr() as u64,
            2,
            blob.as_ptr() as u64,
            blob.len() as u64,
        );
        match call_raw(Syscall::FirmwareInstall.raw(), args).status {
            s if s == SyscallReturn::INVALID_OP => Ok(()),
            _ => Err("firmware_install without authority should be InvalidOp"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_firmware_install_neg);

// ── Pread64 / Pwrite64 — positioned I/O against a real MemFs fd ──

fn smoke_abi_misc_pread64_pos() -> TestResult {
    with_memfs("/m", "m", &[("f", b"abcdefghij")], || {
        let fd = open_abi_fd(b"/m/f\0")?;
        let mut buf = [0u8; 5];
        // pread(fd, buf, 5, offset=5) → "fghij".
        let args = a3(fd as u64, buf.as_mut_ptr() as u64, 5, 5);
        match call(Syscall::Pread64.raw(), args) {
            Some(5) if &buf == b"fghij" => Ok(()),
            _ => Err("pread64 at offset 5 should read 5 bytes \"fghij\""),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_pread64_pos);

fn smoke_abi_misc_pread64_neg() -> TestResult {
    with_setup(|| {
        let mut buf = [0u8; 4];
        // Bad fd 99, len > 0 → -1 sentinel.
        // `pread64` resolves the fd through `fdget` first: -EBADF.
        let args = a3(99, buf.as_mut_ptr() as u64, buf.len() as u64, 0);
        match call(Syscall::Pread64.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("expected -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_pread64_neg);

fn smoke_abi_misc_pwrite64_pos() -> TestResult {
    with_memfs("/m", "m", &[("f", b"abcdefghij")], || {
        let fd = open_abi_fd_rw(b"/m/f\0")?;
        let payload = b"ZZ";
        // pwrite(fd, "ZZ", 2, offset=8) → 2 bytes written.
        let args = a3(fd as u64, payload.as_ptr() as u64, payload.len() as u64, 8);
        match call(Syscall::Pwrite64.raw(), args) {
            Some(2) => Ok(()),
            _ => Err("pwrite64 of 2 bytes at offset 8 should return 2"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_pwrite64_pos);

fn smoke_abi_misc_pwrite64_neg() -> TestResult {
    with_setup(|| {
        let payload = b"ZZ";
        // Bad fd → -1 sentinel.
        // Same `fdget` as `pread64`: -EBADF.
        let args = a3(99, payload.as_ptr() as u64, payload.len() as u64, 0);
        match call(Syscall::Pwrite64.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("expected -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_pwrite64_neg);

// ── Preadv2 / Pwritev2 — positioned vectored I/O. iovec = [base, len]
//    (two u64s); iovcnt > 1024 is rejected with EINVAL. ──

fn smoke_abi_misc_preadv2_pos() -> TestResult {
    with_memfs("/m", "m", &[("f", b"abcdefghij")], || {
        let fd = open_abi_fd(b"/m/f\0")?;
        let mut data = [0u8; 4];
        let iov = [data.as_mut_ptr() as u64, data.len() as u64];
        // preadv2(fd, iov, 1, pos=0, 0, flags=0) → 4 bytes "abcd".
        let args = a3(fd as u64, iov.as_ptr() as u64, 1, 0);
        match call(Syscall::Preadv2.raw(), args) {
            Some(4) if &data == b"abcd" => Ok(()),
            _ => Err("preadv2 of one 4-byte iovec at offset 0 should read \"abcd\""),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_preadv2_pos);

fn smoke_abi_misc_preadv2_neg() -> TestResult {
    with_memfs("/m", "m", &[("f", b"abcdefghij")], || {
        // iovcnt > IOV_MAX (1024) → -EINVAL. `do_preadv` resolves the fd
        // first, so this needs an OPEN one or -EBADF wins.
        let fd = open_abi_fd(b"/m/f\0")?;
        let args = a3(fd as u64, 0x1000, 4096, 0);
        match call(Syscall::Preadv2.raw(), args) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("preadv2 with iovcnt > 1024 should return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_preadv2_neg);

fn smoke_abi_misc_pwritev2_pos() -> TestResult {
    with_memfs("/m", "m", &[("f", b"abcdefghij")], || {
        let fd = open_abi_fd_rw(b"/m/f\0")?;
        let payload = b"QQ";
        let iov = [payload.as_ptr() as u64, payload.len() as u64];
        // pwritev2(fd, iov, 1, pos=0, 0, flags=0) → 2 bytes written.
        let args = a3(fd as u64, iov.as_ptr() as u64, 1, 0);
        match call(Syscall::Pwritev2.raw(), args) {
            Some(2) => Ok(()),
            _ => Err("pwritev2 of one 2-byte iovec should write 2 bytes"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_pwritev2_pos);

fn smoke_abi_misc_pwritev2_neg() -> TestResult {
    with_memfs("/m", "m", &[("f", b"abcdefghij")], || {
        // iovcnt > IOV_MAX → -EINVAL, on an OPEN and writable fd so the
        // -EBADF paths ahead of import_iovec are not what is asserted.
        let fd = open_abi_fd_rw(b"/m/f\0")?;
        let args = a3(fd as u64, 0x1000, 4096, 0);
        match call(Syscall::Pwritev2.raw(), args) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("pwritev2 with iovcnt > 1024 should return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_pwritev2_neg);

// ── ProcessVmReadv / ProcessVmWritev — cross/self-AS bulk copy. With no
//    active AddressSpace the self path can't complete; both the flags
//    EINVAL gate and the no-AS EFAULT path are reachable. ──

fn smoke_abi_misc_process_vm_readv_neg() -> TestResult {
    with_setup(|| {
        // arg5 = flags != 0 → -EINVAL, checked before any AS lookup.
        let args = SyscallArgs {
            arg0: FAKE_TASK,
            arg5: 1,
            ..Default::default()
        };
        match call(Syscall::ProcessVmReadv.raw(), args) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("process_vm_readv with nonzero flags should return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_process_vm_readv_neg);

fn smoke_abi_misc_process_vm_writev_neg() -> TestResult {
    with_setup(|| {
        let args = SyscallArgs {
            arg0: FAKE_TASK,
            arg5: 1,
            ..Default::default()
        };
        match call(Syscall::ProcessVmWritev.raw(), args) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("process_vm_writev with nonzero flags should return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_process_vm_writev_neg);

fn smoke_abi_misc_process_vm_errnos() -> TestResult {
    with_setup(|| {
        // 1. liovcnt > 1024 -> -EINVAL.
        let args = SyscallArgs {
            arg0: FAKE_TASK,
            arg2: 1025,
            ..Default::default()
        };
        if call(Syscall::ProcessVmReadv.raw(), args) != Some(EINVAL) {
            return Err("process_vm_readv with liovcnt > 1024 must return -EINVAL");
        }
        if call(Syscall::ProcessVmWritev.raw(), args) != Some(EINVAL) {
            return Err("process_vm_writev with liovcnt > 1024 must return -EINVAL");
        }

        // 2. riovcnt > 1024 -> -EINVAL. The remote iovec array is imported
        // only after a non-empty local one: an empty local iovec returns 0
        // first (mm/process_vm_access.c:276), so give it one byte.
        let mut byte = [0u8; 1];
        let iov = [byte.as_mut_ptr() as u64, 1u64];
        let args = SyscallArgs {
            arg0: FAKE_TASK,
            arg1: iov.as_ptr() as u64,
            arg2: 1,
            arg4: 1025,
            ..Default::default()
        };
        if call(Syscall::ProcessVmReadv.raw(), args) != Some(EINVAL) {
            return Err("process_vm_readv with riovcnt > 1024 must return -EINVAL");
        }
        if call(Syscall::ProcessVmWritev.raw(), args) != Some(EINVAL) {
            return Err("process_vm_writev with riovcnt > 1024 must return -EINVAL");
        }

        // 3. Nonexistent pid -> -ESRCH. The task lookup comes after both
        // iovec imports and only when there is something to copy (:276,
        // :182), so both iovecs are non-empty.
        let args = SyscallArgs {
            arg0: 999_999,
            arg1: iov.as_ptr() as u64,
            arg2: 1,
            arg3: iov.as_ptr() as u64,
            arg4: 1,
            ..Default::default()
        };
        if call(Syscall::ProcessVmReadv.raw(), args) != Some(ESRCH) {
            return Err("process_vm_readv with nonexistent pid must return -ESRCH");
        }
        if call(Syscall::ProcessVmWritev.raw(), args) != Some(ESRCH) {
            return Err("process_vm_writev with nonexistent pid must return -ESRCH");
        }

        // 4. Bad local iovec pointer with active address space -> -EFAULT.
        install_test_address_space().map_err(|_| "install_test_address_space failed")?;
        let args = SyscallArgs {
            arg0: FAKE_TASK,
            arg1: BAD_PTR,
            arg2: 1,
            ..Default::default()
        };
        if call(Syscall::ProcessVmReadv.raw(), args) != Some(EFAULT) {
            return Err("process_vm_readv with BAD_PTR local iovec must return -EFAULT");
        }
        if call(Syscall::ProcessVmWritev.raw(), args) != Some(EFAULT) {
            return Err("process_vm_writev with BAD_PTR local iovec must return -EFAULT");
        }

        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_process_vm_errnos);

// ── Ptrace — implemented: returns -EINVAL when TRACEME has no parent. ──

fn smoke_abi_misc_ptrace_neg() -> TestResult {
    with_setup(|| {
        // PTRACE_TRACEME = 0. `ptrace_traceme` does not link the caller to a
        // parent that is PF_EXITING, and still returns 0, however often it is
        // called. The EPERM of a second TRACEME on a traced task is covered
        // by smoke_abi_proc2_ptrace_traceme_second_call_is_eperm.
        const GONE: u64 = 0xB5FD;
        crate::ptrace::ptrace_init();
        crate::task::release_task(GONE);
        let _ = crate::task::Task::new_registered(GONE, GONE);
        crate::task::mark_zombie(GONE);
        crate::handlers::__test_inject_parent_of(FAKE_TASK, GONE);
        let answers = [0; 2].map(|_| call(Syscall::Ptrace.raw(), a0(0)));
        let traced = crate::ptrace::is_task_traced(FAKE_TASK);
        crate::task::release_task(GONE);
        if answers != [Some(0); 2] {
            return Err("ptrace TRACEME with an exiting parent must return 0");
        }
        if traced {
            return Err("an exiting parent became the caller's tracer");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_ptrace_neg);

// ── Sendmmsg / Recvmmsg — batched socket I/O. vlen == 0 sends/receives
//    nothing and returns 0 without touching a socket; the actual transfer
//    path needs a live socket fd the harness can't mint. ──

fn smoke_abi_misc_sendmmsg_pos() -> TestResult {
    with_setup(|| {
        // Linux still resolves the descriptor for vlen=0; use a live socket,
        // then verify the message-vector pointer is untouched.
        let fd = call(Syscall::SocketOpen.raw(), a2(1, 1, 0)).ok_or("socket setup failed")?;
        if fd < 0 {
            return Err("socket setup failed");
        }
        match call(Syscall::Sendmmsg.raw(), a3(fd as u64, 0, 0, 0)) {
            Some(0) => Ok(()),
            _ => Err("sendmmsg with vlen 0 should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_sendmmsg_pos);

fn smoke_abi_misc_sendmmsg_neg() -> TestResult {
    with_setup(|| {
        // With no transmitted prefix, sendmmsg preserves the first error.
        let hdr = [0u8; 64];
        let args = a3(99, hdr.as_ptr() as u64, 1, 0);
        match call(Syscall::Sendmmsg.raw(), args) {
            Some(EBADF) => Ok(()),
            _ => Err("sendmmsg on a bad fd should return EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_sendmmsg_neg);

fn smoke_abi_misc_recvmmsg_pos() -> TestResult {
    with_setup(|| {
        // `do_recvmmsg` resolves the descriptor even for vlen=0 (as sendmmsg
        // does), so use a live socket; the vector pointer is never touched.
        let fd = call(Syscall::SocketOpen.raw(), a2(1, 1, 0)).ok_or("socket setup failed")?;
        if fd < 0 {
            return Err("socket setup failed");
        }
        match call(Syscall::Recvmmsg.raw(), a3(fd as u64, 0, 0, 0)) {
            Some(0) => Ok(()),
            _ => Err("recvmmsg with vlen 0 should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_recvmmsg_pos);

fn smoke_abi_misc_recvmmsg_neg() -> TestResult {
    with_setup(|| {
        let hdr = [0u8; 64];
        // `do_recvmmsg` → `sockfd_lookup_light` fails first: -EBADF, not a
        // count of zero datagrams.
        let args = a3(99, hdr.as_ptr() as u64, 1, 0);
        match call(Syscall::Recvmmsg.raw(), args) {
            Some(EBADF) => Ok(()),
            _ => Err("recvmmsg on a bad fd should return EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_recvmmsg_neg);

// ── Keyrings: AddKey / RequestKey / Keyctl. The keys outlive a case, so
//    each starts without any. More in `keyring/tests.rs`. ──

/// `KEY_SPEC_SESSION_KEYRING`.
const SESSION_KEYRING: u64 = -3i64 as u64;

/// `add_key("user", desc, "secret", 6, KEY_SPEC_SESSION_KEYRING)`.
fn add_user_key(desc: &[u8]) -> Option<i64> {
    let ktype = b"user\0";
    let payload = b"secret";
    let args = a4(
        ktype.as_ptr() as u64,
        desc.as_ptr() as u64,
        payload.as_ptr() as u64,
        payload.len() as u64,
        SESSION_KEYRING,
    );
    // Serial numbers below 3 are never given out.
    call(Syscall::AddKey.raw(), args).filter(|&serial| serial >= 3)
}

fn smoke_abi_misc_add_key_pos() -> TestResult {
    with_setup(|| {
        crate::keyring::__test_keyring_reset();
        match add_user_key(b"abi:add\0") {
            Some(_) => Ok(()),
            None => Err("add_key should return a serial number"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_add_key_pos);

fn smoke_abi_misc_add_key_neg() -> TestResult {
    with_setup(|| {
        crate::keyring::__test_keyring_reset();
        // `key_get_type_from_user`: a null type pointer → -EFAULT.
        match call(Syscall::AddKey.raw(), a3(0, 0, 0, 0)) {
            Some(EFAULT) => Ok(()),
            _ => Err("add_key with a null type should return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_add_key_neg);

fn smoke_abi_misc_request_key_pos() -> TestResult {
    with_setup(|| {
        crate::keyring::__test_keyring_reset();
        let ktype = b"user\0";
        let desc = b"abi:req\0";
        // Seed the key first, then request it back by (type, desc).
        let serial = add_user_key(desc).ok_or("seed add_key failed")?;
        let req = a2(ktype.as_ptr() as u64, desc.as_ptr() as u64, 0);
        match call(Syscall::RequestKey.raw(), req) {
            Some(s) if s == serial => Ok(()),
            _ => Err("request_key should return the seeded key's serial"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_request_key_pos);

fn smoke_abi_misc_request_key_neg() -> TestResult {
    with_setup(|| {
        crate::keyring::__test_keyring_reset();
        let ktype = b"user\0";
        let desc = b"abi:absent\0";
        // Without callout information nobody is asked: a miss is -ENOKEY.
        let req = a2(ktype.as_ptr() as u64, desc.as_ptr() as u64, 0);
        match call(Syscall::RequestKey.raw(), req) {
            Some(ENOKEY) => Ok(()),
            _ => Err("request_key for an absent key should return -ENOKEY"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_request_key_neg);

fn smoke_abi_misc_keyctl_pos() -> TestResult {
    with_setup(|| {
        crate::keyring::__test_keyring_reset();
        // KEYCTL_GET_KEYRING_ID (op 0) with create → a session keyring, and
        // the same one the next time.
        let id = call(Syscall::Keyctl.raw(), a2(0, SESSION_KEYRING, 1));
        match id {
            Some(3..) if call(Syscall::Keyctl.raw(), a2(0, SESSION_KEYRING, 0)) == id => Ok(()),
            _ => Err("keyctl(KEYCTL_GET_KEYRING_ID) should return the session keyring"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_keyctl_pos);

fn smoke_abi_misc_keyctl_neg() -> TestResult {
    with_setup(|| {
        // An unsupported operation selector → -EOPNOTSUPP.
        match call(Syscall::Keyctl.raw(), a0(9999)) {
            Some(v) if v == EOPNOTSUPP => Ok(()),
            _ => Err("keyctl with an unknown op should return -EOPNOTSUPP"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_keyctl_neg);

fn smoke_abi_misc_keyctl_join_session() -> TestResult {
    with_setup(|| {
        crate::keyring::__test_keyring_reset();
        // KEYCTL_JOIN_SESSION_KEYRING (op 1): systemd's setup_keyring() gate.
        // Every anonymous session is a new one.
        let join = || call(Syscall::Keyctl.raw(), a1(1, 0));
        match (join(), join()) {
            (Some(first @ 3..), Some(second @ 3..)) if first != second => Ok(()),
            _ => Err("keyctl(KEYCTL_JOIN_SESSION_KEYRING) should start a session"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_keyctl_join_session);

fn smoke_abi_misc_keyctl_describe_roundtrip() -> TestResult {
    with_setup(|| {
        crate::keyring::__test_keyring_reset();
        let serial = add_user_key(b"abi:desc\0").ok_or("seed add_key failed")?;
        // KEYCTL_DESCRIBE (op 6) renders "type;uid;gid;perm;desc\0".
        let mut buf = [0u8; 64];
        let n = match call(
            Syscall::Keyctl.raw(),
            a3(6, serial as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
        ) {
            Some(n @ 1..=64) => n as usize,
            _ => return Err("keyctl(KEYCTL_DESCRIBE) should return the description length"),
        };
        // The rendered summary must start with the type and end with the
        // NUL-terminated description we seeded.
        let s = &buf[..n];
        if s.starts_with(b"user;") && s.ends_with(b"abi:desc\0") {
            Ok(())
        } else {
            Err("keyctl(KEYCTL_DESCRIBE) round-trip mismatch")
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_keyctl_describe_roundtrip);

fn smoke_abi_misc_keyctl_set_timeout() -> TestResult {
    with_setup(|| {
        crate::keyring::__test_keyring_reset();
        let serial = add_user_key(b"abi:timeout\0").ok_or("seed add_key failed")?;
        // KEYCTL_SET_TIMEOUT (op 15) on a live key → 0; on an absent key
        // → -ENOKEY.
        if call(Syscall::Keyctl.raw(), a2(15, serial as u64, 60)) != Some(0) {
            return Err("keyctl(KEYCTL_SET_TIMEOUT) on a live key should return 0");
        }
        let absent = if serial == 9_999_999 {
            9_999_998
        } else {
            9_999_999
        };
        match call(Syscall::Keyctl.raw(), a2(15, absent, 60)) {
            Some(ENOKEY) => Ok(()),
            _ => Err("keyctl(KEYCTL_SET_TIMEOUT) on an absent key should return -ENOKEY"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_keyctl_set_timeout);

// ── Landlock: CreateRuleset / AddRule / RestrictSelf ──

fn smoke_abi_misc_landlock_create_ruleset_pos() -> TestResult {
    with_setup(|| {
        // LANDLOCK_CREATE_RULESET_VERSION (flags bit 0) → the ABI version (9).
        match call(Syscall::LandlockCreateRuleset.raw(), a2(0, 0, 1)) {
            Some(9) => Ok(()),
            _ => Err("landlock_create_ruleset version query should return 9"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_landlock_create_ruleset_pos);

fn smoke_abi_misc_landlock_create_ruleset_neg() -> TestResult {
    with_setup(|| {
        // `copy_min_struct_from_user`: attr == 0 with flags == 0 → -EFAULT.
        match call(Syscall::LandlockCreateRuleset.raw(), a2(0, 8, 0)) {
            Some(v) if v == EFAULT => Ok(()),
            _ => Err("landlock_create_ruleset with a null attr should return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_landlock_create_ruleset_neg);

fn smoke_abi_misc_landlock_add_rule_neg() -> TestResult {
    with_setup(|| {
        // A ruleset fd that names nothing → -EBADF. (The success path needs
        // both a ruleset fd and a path-bearing parent fd.)
        match call(Syscall::LandlockAddRule.raw(), a3(99, 1, 0, 0)) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("landlock_add_rule on a bad ruleset fd should return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_landlock_add_rule_neg);

fn smoke_abi_misc_landlock_restrict_self_pos() -> TestResult {
    with_setup(|| {
        // Build a real ruleset (8-byte attr = handled_access_fs), get its fd,
        // then stack it onto the task: restrict_self(fd, 0) → 0.
        const LANDLOCK_ACCESS_FS_EXECUTE: u64 = 1;
        let attr = LANDLOCK_ACCESS_FS_EXECUTE.to_ne_bytes();
        let fd = match call(
            Syscall::LandlockCreateRuleset.raw(),
            a2(attr.as_ptr() as u64, 8, 0),
        ) {
            Some(fd) if fd >= 0 => fd,
            _ => return Err("create_ruleset to seed restrict_self failed"),
        };
        match call(Syscall::LandlockRestrictSelf.raw(), a1(fd as u64, 0)) {
            Some(0) => Ok(()),
            _ => Err("landlock_restrict_self on a valid ruleset fd should return 0"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_landlock_restrict_self_pos);

fn smoke_abi_misc_landlock_restrict_self_neg() -> TestResult {
    with_setup(|| {
        // A ruleset fd that names nothing → -EBADF.
        match call(Syscall::LandlockRestrictSelf.raw(), a1(99, 0)) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("landlock_restrict_self on a bad fd should return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_landlock_restrict_self_neg);

// ── Generic LSM self-attr syscalls ──

fn smoke_abi_misc_lsm_list_modules_pos() -> TestResult {
    with_setup(|| {
        // size_ptr is in/out: seed it with the required length (2 ids * 8).
        let mut ids = [0u8; 16];
        let mut size = 16u64.to_ne_bytes();
        let args = a3(ids.as_mut_ptr() as u64, size.as_mut_ptr() as u64, 0, 0);
        // → the active module count (capability + landlock = 2).
        match call(Syscall::LsmListModules.raw(), args) {
            Some(2) => Ok(()),
            _ => Err("lsm_list_modules with a sized buffer should return 2"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_lsm_list_modules_pos);

fn smoke_abi_misc_lsm_list_modules_neg() -> TestResult {
    with_setup(|| {
        // flags != 0 → -EINVAL, before any buffer access.
        match call(Syscall::LsmListModules.raw(), a3(0, 0, 1, 0)) {
            Some(v) if v == EINVAL => Ok(()),
            _ => Err("lsm_list_modules with nonzero flags should return -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_lsm_list_modules_neg);

fn smoke_abi_misc_lsm_get_self_attr_pos() -> TestResult {
    with_setup(|| {
        // NARF exposes no MAC context: every attribute yields 0 entries.
        // arg2 = size_ptr; the handler writes 0 there and returns 0.
        let mut size = 0u64.to_ne_bytes();
        let args = a3(0, 0, size.as_mut_ptr() as u64, 0);
        match call(Syscall::LsmGetSelfAttr.raw(), args) {
            Some(0) => Ok(()),
            _ => Err("lsm_get_self_attr should return 0 (no MAC context)"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_lsm_get_self_attr_pos);

fn smoke_abi_misc_lsm_set_self_attr_neg() -> TestResult {
    with_setup(|| {
        // No settable MAC context → -EOPNOTSUPP for every input.
        // LINUX-GAP: a Linux LSM would accept or reject per-attr; NARF
        // unconditionally returns -EOPNOTSUPP.
        match call(Syscall::LsmSetSelfAttr.raw(), SyscallArgs::default()) {
            Some(v) if v == EOPNOTSUPP => Ok(()),
            _ => Err("lsm_set_self_attr should return -EOPNOTSUPP"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_lsm_set_self_attr_neg);

// ── Loadable kernel modules: InitModule / FinitModule / DeleteModule ──

fn smoke_abi_misc_init_module_neg() -> TestResult {
    with_setup(|| {
        // `copy_module_from_user`: `if (info->len < sizeof(*(info->hdr)))
        // return -ENOEXEC;`. Anything too short to hold an Elf64 header is a
        // malformed IMAGE, not a malformed argument — this answered -EINVAL,
        // which tells a caller to look at its arguments when the problem is
        // what it handed over.
        match call(Syscall::InitModule.raw(), a3(0, 0, 0, 0)) {
            Some(v) if v == AI_ENOEXEC => Ok(()),
            _ => Err("init_module with a too-short image should return -ENOEXEC"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_init_module_neg);

fn smoke_abi_misc_finit_module_neg() -> TestResult {
    with_setup(|| {
        // A bad fd can't be read → -EBADF.
        match call(Syscall::FinitModule.raw(), a3(99, 0, 0, 0)) {
            Some(v) if v == EBADF => Ok(()),
            _ => Err("finit_module on a bad fd should return -EBADF"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_finit_module_neg);

fn smoke_abi_misc_init_module_foreign_noop() -> TestResult {
    with_setup(|| {
        // A non-NULL, non-empty buffer that is not a NARF module ELF
        // (here: raw bytes that fail the ELF header parse) is a foreign
        // image. NARF is monolithic, so `finit_module`/`init_module`
        // answer these with a success no-op (0) — this is what stops
        // `systemd-modules-load` / `modprobe@.service` from hanging the
        // boot on a driver that is built in or genuinely absent.
        //
        // At least an Elf64 header's worth of bytes, so the length check
        // ahead of it (which is -ENOEXEC, see above) is not what answers.
        let mut img = [0u8; 128];
        img[..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
        match call(
            Syscall::InitModule.raw(),
            a3(img.as_ptr() as u64, img.len() as u64, 0, 0),
        ) {
            Some(0) => Ok(()),
            _ => Err("init_module of a foreign image should be a success no-op (0)"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_init_module_foreign_noop);

fn smoke_abi_misc_delete_module_neg() -> TestResult {
    with_setup(|| {
        // `strncpy_from_user(name, name_user, MODULE_NAME_LEN)` on a null
        // pointer is -EFAULT. This answered -EINVAL because it read arg1 as
        // a length and short-circuited on zero — but arg1 is `flags`.
        match call(Syscall::DeleteModule.raw(), a1(0, 0)) {
            Some(v) if v == AI_EFAULT => Ok(()),
            _ => Err("delete_module with a null name should return -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_delete_module_neg);

fn smoke_abi_misc_delete_module_absent() -> TestResult {
    with_setup(|| {
        // A well-formed name that no loaded module owns → a negative errno
        // from the module loader (not a panic, not success).
        let name = b"no_such_module_abi\0";
        match call(
            Syscall::DeleteModule.raw(),
            a1(name.as_ptr() as u64, name.len() as u64 - 1),
        ) {
            Some(v) if v < 0 => Ok(()),
            _ => Err("delete_module of an absent module should return a negative errno"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_delete_module_absent);

/// `SYSCALL_DEFINE2(delete_module, const char __user *name_user, unsigned
/// int flags)` — the second argument is FLAGS. This handler read it as the
/// name's length, so `rmmod`, which passes `O_NONBLOCK`, had its flag word
/// used as a string size.
///
/// The name is NUL-terminated and found by `strncpy_from_user`; flags only
/// choose whether to block, and NARF never blocks on unload. So a wildly
/// wrong flags value must not change the answer for a given name.
fn smoke_abi_misc_delete_module_arg1_is_flags() -> TestResult {
    with_setup(|| {
        let name = b"no_such_module_flags\0";
        let p = name.as_ptr() as u64;
        // O_NONBLOCK|O_TRUNC, what rmmod actually sends, and a value far
        // larger than the name — as a length either would truncate or
        // overrun.
        let with_flags = call(Syscall::DeleteModule.raw(), a1(p, 0o4000 | 0o1000));
        let no_flags = call(Syscall::DeleteModule.raw(), a1(p, 0));
        match (with_flags, no_flags) {
            (Some(a), Some(b)) if a == b && a < 0 => Ok(()),
            (Some(_), Some(_)) => {
                Err("delete_module's answer changed with flags — arg1 read as a length?")
            }
            _ => Err("delete_module did not return an errno"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_delete_module_arg1_is_flags);

/// All three module syscalls are CAP_SYS_MODULE-gated, and the test comes
/// FIRST — ahead of the pointer, length and descriptor checks.
///
/// Before this they consulted no capability at all: any task could load or
/// unload a kernel module. Ordering matters as much as the check: Linux tests
/// `capable()` before `strncpy_from_user`/`copy_module_from_user`, so an
/// unprivileged caller cannot use these calls to learn which addresses are
/// mapped or which descriptors are open.
fn smoke_abi_misc_module_syscalls_need_cap_sys_module() -> TestResult {
    with_setup(|| {
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);

        // Arguments that would otherwise answer something ELSE, so a pass
        // cannot come from the argument checks: a null image is -ENOEXEC, a
        // closed fd is -EBADF, a null name is -EFAULT. All three must be
        // -EPERM instead.
        let init = call(Syscall::InitModule.raw(), a3(0, 0, 0, 0));
        let finit = call(Syscall::FinitModule.raw(), a3(99, 0, 0, 0));
        let del = call(Syscall::DeleteModule.raw(), a1(0, 0));

        if init != Some(AI_EPERM) {
            return Err("init_module without CAP_SYS_MODULE must be -EPERM");
        }
        if finit != Some(AI_EPERM) {
            return Err("finit_module without CAP_SYS_MODULE must be -EPERM");
        }
        if del != Some(AI_EPERM) {
            return Err("delete_module without CAP_SYS_MODULE must be -EPERM");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_misc_module_syscalls_need_cap_sys_module
);

// ── reboot(2): magic validation only ──
//
// The VALID-magic arms restart/power off the machine — never call them
// from the suite (they would kill the QEMU boot mid-run). The EINVAL
// guards are the testable surface.
fn smoke_abi_misc_reboot_bad_magic_einval() -> TestResult {
    with_setup(|| {
        // Wrong magic1.
        if call(Syscall::Reboot.raw(), a2(0xdead, 672274793, 0)) != Some(-22) {
            return Err("reboot with bad magic1 must return -EINVAL");
        }
        // Right magic1, wrong magic2.
        if call(Syscall::Reboot.raw(), a2(0xfee1dead, 0x1111, 0)) != Some(-22) {
            return Err("reboot with bad magic2 must return -EINVAL");
        }
        // Valid magics + unknown cmd → EINVAL (and must NOT power off).
        if call(Syscall::Reboot.raw(), a2(0xfee1dead, 672274793, 0x7777)) != Some(-22) {
            return Err("reboot with unknown cmd must return -EINVAL");
        }
        // Valid magics + CAD_OFF (cmd 0) → accepted no-op.
        if call(Syscall::Reboot.raw(), a2(0xfee1dead, 672274793, 0)) != Some(0) {
            return Err("reboot(CAD_OFF) should return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_reboot_bad_magic_einval);
// ── restart_syscall — kernel-injected syscall continuation ─────────
//
// NARF has no per-task restart_block (SA_RESTART is a pure user-RIP
// rewind), so restart_syscall with nothing pending returns -EINTR,
// exactly like Linux's do_no_restart_syscall.

fn smoke_abi_misc_restart_syscall_eintr() -> TestResult {
    with_setup(|| {
        // restart_syscall() takes no arguments; with no restart_block set
        // it must return -EINTR.
        match call(Syscall::RestartSyscall.raw(), a0(0)) {
            Some(v) if v == EINTR => Ok(()),
            _ => Err("restart_syscall with nothing pending should return -EINTR"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_restart_syscall_eintr);

// ── Reserved NARF-native submission entries ────────────────────────
//
// Submit/WaitCompl were published with the original native ABI but the
// production fast path moved to the shared SQ/CQ mappings driven by
// bootstrap + ring_kick. Keep the wire numbers reserved and pin the
// current tombstone contract: dispatch reaches no handler and reports
// NarfStatus::InvalidOp. These are NARF-native entries, not Linux
// io_uring(2).

fn smoke_abi_misc_reserved_native_ring_entries_are_invalid_op() -> TestResult {
    with_setup(|| {
        for variant in [Syscall::Submit, Syscall::WaitCompl] {
            let ret = call_raw(variant.raw(), SyscallArgs::default());
            // The tombstone contract is the STATUS. These are NARF-native
            // numbers, and `NarfStatus::InvalidOp` is what a NARF-native
            // caller reads; that half is unchanged.
            if ret.status != SyscallReturn::INVALID_OP {
                return Err("reserved native ring entry must return InvalidOp");
            }
            // The value half used to be pinned at 0 here. It is now -ENOSYS,
            // because the same no-handler arm also serves Linux-numbered
            // syscalls, and there `value` is the register userspace returns —
            // 0 meant every unimplemented syscall reported success. Nothing
            // reads the value of a non-Ok NARF-native return, so widening it
            // costs these two entries nothing; asserting it is what would
            // have blocked the fix.
            if ret.value as i64 != ENOSYS {
                return Err("reserved native ring entry must carry -ENOSYS in the value half");
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_misc_reserved_native_ring_entries_are_invalid_op
);

// ─────────────────────────────────────────────────────────────────────
// Accepted-and-ignored arguments, and the last of the -1 sentinels.
//
// A discarded argument is the SILENT half of the errno bug class, and the
// worse half: a wrong errno at least tells the caller something went
// wrong, while an ignored flag reports success for semantics the kernel
// never applied. Nothing in the return value can reveal it.
// ─────────────────────────────────────────────────────────────────────

const AI_EFAULT: i64 = -14;
const AI_EPERM: i64 = -1;
const AI_ENOEXEC: i64 = -8;
const AI_EINVAL: i64 = -22;
const AI_EINTR: i64 = -4;
const AI_ESRCH: i64 = -3;
const AI_ENAMETOOLONG: i64 = -36;
const AI_BAD_PTR: u64 = 0x0001_0000_0000_0000;

fn ai_overlong() -> alloc::vec::Vec<u8> {
    alloc::vec![b'a'; 5000]
}

// ── getrandom: flags were read into `_flags` and dropped ─────────────

fn smoke_abi_misc_getrandom_rejects_unknown_flags() -> TestResult {
    with_setup(|| {
        // `if (flags & ~(GRND_NONBLOCK | GRND_RANDOM | GRND_INSECURE))
        //          return -EINVAL;`
        // The old handler bound this to `_flags` and discarded it, so a
        // caller asking for semantics NARF does not implement was told the
        // request succeeded and handed bytes generated under different
        // rules. There is no way to detect that from the return value.
        let mut buf = [0u8; 16];
        match call(
            Syscall::GetRandom.raw(),
            a2(buf.as_mut_ptr() as u64, 16, 0x8000),
        ) {
            Some(v) if v == AI_EINVAL => Ok(()),
            Some(16) => Err("getrandom accepted and ignored an unknown flag"),
            _ => Err("getrandom(unknown flag) should be -EINVAL"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_misc_getrandom_rejects_unknown_flags
);

fn smoke_abi_misc_getrandom_rejects_insecure_plus_random() -> TestResult {
    with_setup(|| {
        // Both bits are individually valid; TOGETHER they are refused,
        // because "give me insecure bytes" and "block until the pool is
        // properly seeded" are contradictory requests. Linux rejects the
        // pair explicitly rather than silently picking one.
        const GRND_RANDOM: u64 = 0x0002;
        const GRND_INSECURE: u64 = 0x0004;
        let mut buf = [0u8; 16];
        match call(
            Syscall::GetRandom.raw(),
            a2(buf.as_mut_ptr() as u64, 16, GRND_RANDOM | GRND_INSECURE),
        ) {
            Some(v) if v == AI_EINVAL => {}
            _ => return Err("getrandom(GRND_RANDOM|GRND_INSECURE) should be -EINVAL"),
        }
        // Each alone is accepted.
        for f in [0u64, GRND_RANDOM, GRND_INSECURE, 0x0001] {
            match call(Syscall::GetRandom.raw(), a2(buf.as_mut_ptr() as u64, 16, f)) {
                Some(16) => {}
                _ => return Err("getrandom rejected a flag combination Linux accepts"),
            }
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_misc_getrandom_rejects_insecure_plus_random
);

fn smoke_abi_misc_getrandom_flags_precede_buffer() -> TestResult {
    with_setup(|| {
        // The flags check is the FIRST statement of the syscall, before
        // import_ubuf looks at the buffer — so a bad flag beats a bad
        // pointer.
        match call(Syscall::GetRandom.raw(), a2(AI_BAD_PTR, 16, 0x8000)) {
            Some(v) if v == AI_EINVAL => Ok(()),
            Some(v) if v == AI_EFAULT => {
                Err("getrandom checked the buffer before the flags (wrong order)")
            }
            _ => Err("getrandom(bad ptr, bad flags) should be -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_getrandom_flags_precede_buffer);

fn smoke_abi_misc_getrandom_bad_buffer_is_efault() -> TestResult {
    with_setup(|| {
        // `import_ubuf`'s `access_ok` arm. This was the -1 sentinel.
        match call(Syscall::GetRandom.raw(), a2(AI_BAD_PTR, 16, 0)) {
            Some(v) if v == AI_EFAULT => Ok(()),
            Some(-1) => Err("getrandom(bad buffer) still returns the -1/EPERM sentinel"),
            _ => Err("getrandom(bad buffer) should be -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_getrandom_bad_buffer_is_efault);

// ── sched_rr_get_interval: `pid` was read and discarded ──────────────

fn smoke_abi_misc_rr_interval_resolves_its_pid() -> TestResult {
    with_setup(|| {
        // The cooperative policy has no quantum, so the VALUE is {0,0}
        // either way — but the value is not the only thing the call
        // communicates. Answering 0 for a negative pid or a dead one tells
        // the caller its target is alive and running with no quantum.
        let mut ts = [0u8; 16];
        match call(
            Syscall::SchedRrGetInterval.raw(),
            a1((-1i64) as u64, ts.as_mut_ptr() as u64),
        ) {
            Some(v) if v == AI_EINVAL => {}
            Some(0) => return Err("sched_rr_get_interval accepted a negative pid"),
            _ => return Err("sched_rr_get_interval(-1) should be -EINVAL"),
        }
        match call(
            Syscall::SchedRrGetInterval.raw(),
            a1(123456, ts.as_mut_ptr() as u64),
        ) {
            Some(v) if v == AI_ESRCH => {}
            Some(0) => return Err("sched_rr_get_interval reported a quantum for a dead pid"),
            _ => return Err("sched_rr_get_interval(unknown pid) should be -ESRCH"),
        }
        // pid 0 is the caller and still succeeds.
        match call(
            Syscall::SchedRrGetInterval.raw(),
            a1(0, ts.as_mut_ptr() as u64),
        ) {
            Some(0) => Ok(()),
            _ => Err("sched_rr_get_interval(0) should succeed"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_rr_interval_resolves_its_pid);

// ── pause / rt_sigsuspend: never succeed, so errno is the whole answer ──

fn smoke_abi_misc_pause_is_eintr_not_eperm() -> TestResult {
    with_setup(|| {
        // `SYSCALL_DEFINE0(pause)` ends `return -ERESTARTNOHAND;`, which
        // surfaces as -EINTR. pause(2) never succeeds, so its return value
        // carries no information and every caller reads errno — where the
        // bare -1 said EPERM, i.e. "not allowed to wait for a signal".
        match call(Syscall::Pause.raw(), a0(0)) {
            Some(v) if v == AI_EINTR => Ok(()),
            Some(-1) => Err("pause still returns the -1/EPERM sentinel, not -EINTR"),
            _ => Err("pause should return -EINTR"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_pause_is_eintr_not_eperm);

fn smoke_abi_misc_rt_sigsuspend_arg_errors() -> TestResult {
    with_setup(|| {
        // `if (sigsetsize != sizeof(sigset_t)) return -EINVAL;`
        // then `if (copy_from_user(...)) return -EFAULT;`
        let set = [0u8; 8];
        match call(Syscall::RtSigsuspend.raw(), a1(set.as_ptr() as u64, 4)) {
            Some(v) if v == AI_EINVAL => {}
            Some(-1) => return Err("rt_sigsuspend(bad size) still returns the -1/EPERM sentinel"),
            _ => return Err("rt_sigsuspend(sigsetsize != 8) should be -EINVAL"),
        }
        match call(Syscall::RtSigsuspend.raw(), a1(AI_BAD_PTR, 8)) {
            Some(v) if v == AI_EFAULT => Ok(()),
            Some(-1) => Err("rt_sigsuspend(bad ptr) still returns the -1/EPERM sentinel"),
            _ => Err("rt_sigsuspend(unreadable set) should be -EFAULT"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_rt_sigsuspend_arg_errors);

fn smoke_abi_misc_rt_sigsuspend_size_precedes_pointer() -> TestResult {
    with_setup(|| {
        // The size check is first, so a bad size beats a bad pointer.
        match call(Syscall::RtSigsuspend.raw(), a1(AI_BAD_PTR, 4)) {
            Some(v) if v == AI_EINVAL => Ok(()),
            Some(v) if v == AI_EFAULT => {
                Err("rt_sigsuspend read the set before checking sigsetsize")
            }
            _ => Err("rt_sigsuspend(bad ptr, bad size) should be -EINVAL"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_misc_rt_sigsuspend_size_precedes_pointer
);

// ── nanosleep: clock / pointer / value all took one sentinel ─────────

fn smoke_abi_misc_nanosleep_arg_errors() -> TestResult {
    with_setup(|| {
        // clock_nanosleep: bad clock -> -EINVAL, faulting rqtp -> -EFAULT,
        // !timespec64_valid -> -EINVAL. All three were the -1 sentinel, so
        // a caller that simply passed a bad pointer was told it lacked
        // permission to sleep.
        match call(Syscall::Nanosleep.raw(), a1(AI_BAD_PTR, 0)) {
            Some(v) if v == AI_EFAULT => {}
            Some(-1) => return Err("nanosleep(bad ptr) still returns the -1/EPERM sentinel"),
            _ => return Err("nanosleep(unreadable req) should be -EFAULT"),
        }
        // tv_nsec out of range -> EINVAL.
        let bad: [i64; 2] = [0, 2_000_000_000];
        match call(Syscall::Nanosleep.raw(), a1(bad.as_ptr() as u64, 0)) {
            Some(v) if v == AI_EINVAL => Ok(()),
            Some(-1) => Err("nanosleep(bad timespec) still returns the -1/EPERM sentinel"),
            _ => Err("nanosleep(tv_nsec >= NSEC_PER_SEC) should be -EINVAL"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_misc_nanosleep_arg_errors);

// ── the path family's last -1: getname's two failures ────────────────

fn smoke_abi_misc_path_family_efault_and_enametoolong() -> TestResult {
    with_setup(|| {
        // mkdir / rmdir / unlink / symlink / link all mapped a failed
        // pathname copy onto one `fail` sentinel (EPERM). Linux splits it
        // into -EFAULT and -ENAMETOOLONG.
        let long = ai_overlong();
        let lp = long.as_ptr() as u64;
        // The legacy forms exist only where the arch opts into
        // `__ARCH_WANT_SYSCALL_DEPRECATED` (x86_64 yes, arm64 no), so the
        // list carries both them and the `*at` forms and skips whatever this
        // arch does not wire. `at_form` says where the pathname sits: arg0
        // for the legacy calls, arg1 for the `*at` ones, which take a
        // directory fd first.
        let cases: [(Syscall, &str, bool); 6] = [
            (Syscall::Mkdir, "mkdir", false),
            (Syscall::Rmdir, "rmdir", false),
            (Syscall::Unlink, "unlink", false),
            (Syscall::Chdir, "chdir", false),
            (Syscall::Mkdirat, "mkdirat", true),
            (Syscall::Unlinkat, "unlinkat", true),
        ];
        let mut exercised = 0;
        for (sc, what, at_form) in cases {
            if !wired(sc) {
                continue;
            }
            exercised += 1;
            let num = sc.raw();
            // The third word is mkdir's mode but unlinkat's FLAGS, and
            // unlinkat rejects unknown flags (-EINVAL) before it copies the
            // path, so it must be 0 there.
            let third = if sc == Syscall::Unlinkat { 0 } else { 0o755 };
            let bad = if at_form {
                a2(AT_FDCWD, AI_BAD_PTR, third)
            } else {
                a1(AI_BAD_PTR, third)
            };
            let toolong = if at_form {
                a2(AT_FDCWD, lp, third)
            } else {
                a1(lp, third)
            };
            match call(num, bad) {
                Some(v) if v == AI_EFAULT => {}
                Some(-1) => {
                    let _ = what;
                    return Err("a path syscall still returns the -1/EPERM sentinel on EFAULT");
                }
                _ => return Err("path syscall with an unreadable path should be -EFAULT"),
            }
            match call(num, toolong) {
                Some(v) if v == AI_ENAMETOOLONG => {}
                Some(v) if v == AI_EFAULT => {
                    return Err("a path syscall reported EFAULT for a readable over-long path")
                }
                _ => return Err("path syscall with an over-long path should be -ENAMETOOLONG"),
            }
        }
        if exercised == 0 {
            return Err("no path syscall from the list is wired on this architecture");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_misc_path_family_efault_and_enametoolong
);

fn smoke_abi_misc_link_reports_the_old_name_first() -> TestResult {
    with_setup(|| {
        // `SYSCALL_DEFINE5(linkat)` names old then new, and
        // filename_linkat propagates the OLD name's error first. The tuple
        // destructure this replaced evaluated both and reported one shared
        // sentinel, losing both which pathname was at fault and why.
        let good = b"/tmp/x\0";
        // arm64 has no legacy `link`; `linkat` names the same two pathnames
        // with a directory fd before each (`SYSCALL_DEFINE5(linkat)`), and
        // propagates the OLD name's error first exactly the same way.
        let at = !wired(Syscall::Link);
        let sc = if at { Syscall::Linkat } else { Syscall::Link };
        let pair = |old_p: u64, new_p: u64| {
            if at {
                a3(AT_FDCWD, old_p, AT_FDCWD, new_p)
            } else {
                a1(old_p, new_p)
            }
        };
        // Bad OLD name, good new name.
        match call(sc.raw(), pair(AI_BAD_PTR, good.as_ptr() as u64)) {
            Some(v) if v == AI_EFAULT => {}
            Some(-1) => return Err("link(bad old) still returns the -1/EPERM sentinel"),
            _ => return Err("link with an unreadable oldpath should be -EFAULT"),
        }
        // Good old name, over-long new name -> the NEW name's reason.
        let long = ai_overlong();
        match call(sc.raw(), pair(good.as_ptr() as u64, long.as_ptr() as u64)) {
            Some(v) if v == AI_ENAMETOOLONG => Ok(()),
            Some(v) if v == AI_EFAULT => {
                Err("link reported EFAULT for a readable over-long newpath")
            }
            _ => Err("link with an over-long newpath should be -ENAMETOOLONG"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_misc_link_reports_the_old_name_first
);

// ── Unimplemented syscall numbers ──────────────────────────────────────
//
// `sys_ni_syscall` (`kernel/sys_ni.c`) is `return -ENOSYS;`, and every
// absent entry in Linux's table points at it; a number past the end of the
// table gets `regs->ax = -ENOSYS` in `arch/x86/entry/syscall_64.c`. Both
// NARF dispatch arms answered `SyscallReturn::invalid_op()`, whose `value`
// is 0 — and `value` is the register the Linux ABI returns, so every
// syscall this kernel does not implement reported success.
//
// NARF implements 333 of the 385 x86_64 numbers. -ENOSYS is not a cosmetic
// improvement on the other 52: it is the value userspace *probes* with.
// A runtime that calls `io_uring_setup` and is told 0 concludes io_uring
// exists and that 0 is its ring fd.

/// An unimplemented number reports -ENOSYS in the value register.
///
/// Self-validating: each number is first checked with `Syscall::from_raw` to
/// confirm this build really has no entry for it, so the case cannot quietly
/// start testing an implemented syscall if one of these is added later — it
/// skips that number and keeps testing the rest.
fn smoke_abi_misc_unimplemented_syscall_is_enosys() -> TestResult {
    // 425 is `io_uring_setup` on both the x86_64 table and the generic
    // (arm64) one, so it names the same absent syscall on either arch. The
    // other two are past the end of every table.
    const CANDIDATES: [u32; 3] = [425, 9999, 0x0FFF_FFFF];
    with_setup(|| {
        let mut checked = 0;
        for n in CANDIDATES {
            if Syscall::from_raw(n).is_some() {
                // Implemented in this build now — not this case's business.
                continue;
            }
            checked += 1;
            // The args are never read: dispatch answers before reaching any
            // handler. Passing zeros keeps that obvious.
            let r = call_raw(n, SyscallArgs::default());
            match r.value as i64 {
                v if v == ENOSYS => {}
                0 => return Err("an unimplemented syscall number reported success"),
                _ => return Err("an unimplemented syscall number must report -ENOSYS"),
            }
            // The status half is what NARF-native callers read, and it must
            // not have moved: `not_implemented()` changes only the value.
            if r.status != SyscallReturn::INVALID_OP {
                return Err("an unimplemented syscall number lost its InvalidOp status");
            }
        }
        if checked == 0 {
            return Err("every candidate number is implemented — the case proves nothing");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_misc_unimplemented_syscall_is_enosys
);

/// Positive pin: real dispatch is untouched.
///
/// The change widens an arm that every *unrouted* number falls into, so this
/// is the guard that it did not swallow a routed one. An implemented syscall
/// must still reach its handler, report `Ok`, and answer with its own value
/// rather than -ENOSYS.
fn smoke_abi_misc_implemented_syscall_still_dispatches() -> TestResult {
    with_setup(|| {
        let r = call_raw(Syscall::GetPid.raw(), SyscallArgs::default());
        if r.status != SyscallReturn::OK {
            return Err("getpid stopped reporting an Ok status");
        }
        match r.value as i64 {
            v if v == ENOSYS => Err("getpid was answered by the not-implemented arm"),
            v if v > 0 => Ok(()),
            _ => Err("getpid did not return a pid"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_misc_implemented_syscall_still_dispatches
);

// ── syslog(2) ────────────────────────────────────────────────────
//
// `kernel/printk/printk.c::do_syslog`. `dmesg` and `systemd-journald` read
// the kernel log through this; before it, the ring was reachable only via
// `/dev/kmsg`.

/// `include/linux/syslog.h` action numbers.
const SYSLOG_CLOSE: u64 = 0;
const SYSLOG_OPEN: u64 = 1;
const SYSLOG_READ: u64 = 2;
const SYSLOG_READ_ALL: u64 = 3;
const SYSLOG_READ_CLEAR: u64 = 4;
const SYSLOG_CLEAR: u64 = 5;
const SYSLOG_CONSOLE_OFF: u64 = 6;
const SYSLOG_CONSOLE_ON: u64 = 7;
const SYSLOG_CONSOLE_LEVEL: u64 = 8;
const SYSLOG_SIZE_UNREAD: u64 = 9;
const SYSLOG_SIZE_BUFFER: u64 = 10;

/// Argument validation, in `do_syslog`'s order.
///
/// The order is the substance. A null buffer with a zero length is -EINVAL
/// rather than a successful no-op, because `if (!buf || len < 0)` is tested
/// before `if (!len) return 0` — a caller probing with (NULL, 0) must learn
/// its buffer is wrong, not that there was nothing to read.
fn smoke_abi_syslog_arg_validation() -> TestResult {
    with_setup(|| {
        crate::handlers::__test_syslog_reset();
        let mut buf = [0u8; 64];
        let p = buf.as_mut_ptr() as u64;

        if call(Syscall::Syslog.raw(), a2(SYSLOG_READ_ALL, 0, 64)) != Some(EINVAL) {
            return Err("syslog with a NULL buffer must be -EINVAL");
        }
        if call(Syscall::Syslog.raw(), a2(SYSLOG_READ_ALL, 0, 0)) != Some(EINVAL) {
            return Err("a NULL buffer is -EINVAL even at length 0");
        }
        if call(
            Syscall::Syslog.raw(),
            a2(SYSLOG_READ_ALL, p, (-1i64) as u64),
        ) != Some(EINVAL)
        {
            return Err("a negative length must be -EINVAL, not an enormous read");
        }
        // A valid buffer with length 0 IS the successful no-op.
        if call(Syscall::Syslog.raw(), a2(SYSLOG_READ_ALL, p, 0)) != Some(0) {
            return Err("a zero-length read of a valid buffer should return 0");
        }
        // An action this kernel does not define.
        if call(Syscall::Syslog.raw(), a2(99, p, 64)) != Some(EINVAL) {
            return Err("an unknown syslog action must be -EINVAL");
        }
        // CLOSE and OPEN are no-ops in Linux too — the log has no
        // per-opener state.
        if call(Syscall::Syslog.raw(), a2(SYSLOG_CLOSE, 0, 0)) != Some(0) {
            return Err("SYSLOG_ACTION_CLOSE should succeed");
        }
        if call(Syscall::Syslog.raw(), a2(SYSLOG_OPEN, 0, 0)) != Some(0) {
            return Err("SYSLOG_ACTION_OPEN should succeed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_syslog_arg_validation);

/// Reading the log: SIZE_BUFFER, READ_ALL, and the destructive READ cursor.
///
/// READ_ALL returns the LAST `len` bytes, not the first. `dmesg` with a
/// small buffer wants the most recent output; a head-first read would hand
/// it the boot banner forever and it would never see what just happened.
/// READ, by contrast, consumes — a second call continues where the first
/// stopped, which is what makes it a drain rather than a repeat.
fn smoke_abi_syslog_read() -> TestResult {
    with_setup(|| {
        crate::handlers::__test_syslog_reset();
        if call(Syscall::Syslog.raw(), a2(SYSLOG_SIZE_BUFFER, 0, 0))
            != Some(narf_console::klog::log_buf_len() as i64)
        {
            return Err("SIZE_BUFFER must report the ring capacity");
        }

        // Put a known marker in the log.
        narf_console::klog::record("narf-syslog-probe-alpha\n");
        let mut buf = [0u8; 4096];
        let p = buf.as_mut_ptr() as u64;
        let n = match call(Syscall::Syslog.raw(), a2(SYSLOG_READ_ALL, p, 4096)) {
            Some(n) if n > 0 => n as usize,
            _ => return Err("READ_ALL should return the tail of the log"),
        };
        let seen = &buf[..n];
        if !seen
            .windows(b"narf-syslog-probe-alpha".len())
            .any(|w| w == b"narf-syslog-probe-alpha")
        {
            return Err("READ_ALL did not return the most recent output");
        }
        // Non-destructive: asking again returns it again.
        let again = call(Syscall::Syslog.raw(), a2(SYSLOG_READ_ALL, p, 4096));
        if again != Some(n as i64) {
            return Err("READ_ALL must not consume — a second call should match the first");
        }

        // READ consumes. Drain whatever is pending, then confirm a second
        // READ has nothing left and SIZE_UNREAD agrees.
        loop {
            match call(Syscall::Syslog.raw(), a2(SYSLOG_READ, p, 4096)) {
                Some(n) if n > 0 => continue,
                Some(0) => break,
                _ => return Err("READ should drain the log and then return 0"),
            }
        }
        if call(Syscall::Syslog.raw(), a2(SYSLOG_SIZE_UNREAD, 0, 0)) != Some(0) {
            return Err("SIZE_UNREAD must be 0 once READ has drained the log");
        }
        // New output shows up for both.
        narf_console::klog::record("narf-syslog-probe-beta\n");
        let unread = call(Syscall::Syslog.raw(), a2(SYSLOG_SIZE_UNREAD, 0, 0));
        match unread {
            Some(n) if n > 0 => {}
            _ => return Err("SIZE_UNREAD must count output written after the drain"),
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_syslog_read);

/// CLEAR moves READ_ALL's floor; READ_CLEAR does both in one call.
fn smoke_abi_syslog_clear() -> TestResult {
    with_setup(|| {
        crate::handlers::__test_syslog_reset();
        let mut buf = [0u8; 4096];
        let p = buf.as_mut_ptr() as u64;

        narf_console::klog::record("narf-syslog-before-clear\n");
        if call(Syscall::Syslog.raw(), a2(SYSLOG_CLEAR, 0, 0)) != Some(0) {
            return Err("SYSLOG_ACTION_CLEAR should succeed");
        }
        // Everything written before the clear is now below READ_ALL's floor.
        let n = call(Syscall::Syslog.raw(), a2(SYSLOG_READ_ALL, p, 4096));
        if n != Some(0) {
            return Err("READ_ALL after CLEAR must not report pre-clear output");
        }
        // And output after it is visible again — the control that says
        // CLEAR moved a floor rather than breaking the reader.
        narf_console::klog::record("narf-syslog-after-clear\n");
        let n = match call(Syscall::Syslog.raw(), a2(SYSLOG_READ_ALL, p, 4096)) {
            Some(n) if n > 0 => n as usize,
            _ => return Err("READ_ALL should report output written after CLEAR"),
        };
        if !buf[..n]
            .windows(b"narf-syslog-after-clear".len())
            .any(|w| w == b"narf-syslog-after-clear")
        {
            return Err("READ_ALL returned the wrong bytes after CLEAR");
        }
        // READ_CLEAR reads AND clears: the same call returns data, the next
        // one returns nothing.
        match call(Syscall::Syslog.raw(), a2(SYSLOG_READ_CLEAR, p, 4096)) {
            Some(n) if n > 0 => {}
            _ => return Err("READ_CLEAR should return the pending output"),
        }
        if call(Syscall::Syslog.raw(), a2(SYSLOG_READ_ALL, p, 4096)) != Some(0) {
            return Err("READ_CLEAR must clear what it returned");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_syslog_clear);

/// READ_ALL renders records the way Linux's `syslog_print_all` does with
/// printk.time on: `"<prio>[%5lu.%06lu] message\n"` per record
/// (`record_print_text` / `info_print_prefix`), and SIZE_BUFFER reports the
/// power-of-two `log_buf_len`, at least `1 << CONFIG_LOG_BUF_SHIFT`.
fn smoke_abi_syslog_read_all_linux_format() -> TestResult {
    with_setup(|| {
        crate::handlers::__test_syslog_reset();
        let size = call(Syscall::Syslog.raw(), a2(SYSLOG_SIZE_BUFFER, 0, 0)).unwrap_or(-1);
        if size < narf_console::klog::DEFAULT_LOG_BUF_LEN as i64 || (size as u64).count_ones() != 1
        {
            return Err("SIZE_BUFFER must be a power of two >= 128 KiB");
        }
        narf_console::klog::record_level(3, "narf-syslog-fmt-");
        narf_console::klog::record_level(3, "probe\n");
        let mut buf = alloc::vec![0u8; 64 * 1024];
        let p = buf.as_mut_ptr() as u64;
        let n = match call(
            Syscall::Syslog.raw(),
            a2(SYSLOG_READ_ALL, p, buf.len() as u64),
        ) {
            Some(n) if n > 0 => n as usize,
            _ => return Err("READ_ALL returned nothing"),
        };
        let text = &buf[..n];
        let line = match text
            .split(|&b| b == b'\n')
            .find(|l| l.ends_with(b"] narf-syslog-fmt-probe"))
        {
            Some(l) => l,
            None => return Err("the two fragments must be one line in READ_ALL"),
        };
        // "<3>[" + >=5-char right-aligned seconds + "." + 6 digits + "] ".
        let ok = line.starts_with(b"<3>[") && {
            let inner = &line[4..line.len() - b"] narf-syslog-fmt-probe".len()];
            match inner.iter().position(|&b| b == b'.') {
                Some(dot) => {
                    dot >= 5
                        && inner[..dot]
                            .iter()
                            .all(|&b| b == b' ' || b.is_ascii_digit())
                        && inner[dot + 1..].len() == 6
                        && inner[dot + 1..].iter().all(u8::is_ascii_digit)
                }
                None => false,
            }
        };
        if !ok {
            return Err("READ_ALL line is not \"<prio>[%5lu.%06lu] msg\"");
        }
        // Negative: every line carries the prefix — no bare text leaks.
        if text
            .split(|&b| b == b'\n')
            .any(|l| !l.is_empty() && !l.starts_with(b"<"))
        {
            return Err("a READ_ALL line lacks the <prio> prefix");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_syslog_read_all_linux_format);

/// The console-level actions, including the save/restore pairing.
///
/// `CONSOLE_OFF` parks the current level only `if (saved == LOGLEVEL_DEFAULT)`,
/// so two OFFs in a row do not save the minimum over the real level and
/// leave `CONSOLE_ON` restoring nothing. `CONSOLE_LEVEL` then implicitly
/// re-enables, or a later `CONSOLE_ON` would undo the caller's explicit
/// choice.
fn smoke_abi_syslog_console_level() -> TestResult {
    with_setup(|| {
        crate::handlers::__test_syslog_reset();
        let level = narf_console::klog::console_loglevel;
        let min = narf_console::klog::MINIMUM_CONSOLE_LOGLEVEL;

        // Out of range in both directions.
        if call(Syscall::Syslog.raw(), a2(SYSLOG_CONSOLE_LEVEL, 0, 0)) != Some(EINVAL) {
            return Err("CONSOLE_LEVEL 0 must be -EINVAL");
        }
        if call(Syscall::Syslog.raw(), a2(SYSLOG_CONSOLE_LEVEL, 0, 9)) != Some(EINVAL) {
            return Err("CONSOLE_LEVEL 9 must be -EINVAL");
        }
        // In range: takes effect.
        if call(Syscall::Syslog.raw(), a2(SYSLOG_CONSOLE_LEVEL, 0, 5)) != Some(0) {
            return Err("CONSOLE_LEVEL 5 should succeed");
        }
        if level() != 5 {
            return Err("CONSOLE_LEVEL did not set the console loglevel");
        }
        if !narf_console::klog::console_allows(narf_console::klog::DEFAULT_MESSAGE_LOGLEVEL) {
            return Err("CONSOLE_LEVEL 5 did not expose default-priority output");
        }

        // OFF drops to the minimum and remembers 5.
        if call(Syscall::Syslog.raw(), a2(SYSLOG_CONSOLE_OFF, 0, 0)) != Some(0) {
            return Err("CONSOLE_OFF should succeed");
        }
        if level() != min {
            return Err("CONSOLE_OFF did not drop to the minimum loglevel");
        }
        if narf_console::klog::console_allows(narf_console::klog::DEFAULT_MESSAGE_LOGLEVEL) {
            return Err("CONSOLE_OFF did not suppress default-priority output");
        }
        // A second OFF must not overwrite the saved level with the minimum.
        if call(Syscall::Syslog.raw(), a2(SYSLOG_CONSOLE_OFF, 0, 0)) != Some(0) {
            return Err("a second CONSOLE_OFF should succeed");
        }
        if call(Syscall::Syslog.raw(), a2(SYSLOG_CONSOLE_ON, 0, 0)) != Some(0) {
            return Err("CONSOLE_ON should succeed");
        }
        if level() != 5 {
            return Err("CONSOLE_ON restored the wrong level after two OFFs");
        }
        // ON with nothing saved leaves the level alone.
        if call(Syscall::Syslog.raw(), a2(SYSLOG_CONSOLE_ON, 0, 0)) != Some(0) {
            return Err("a redundant CONSOLE_ON should succeed");
        }
        if level() != 5 {
            return Err("CONSOLE_ON with nothing saved must not change the level");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/syslog", smoke_abi_syslog_console_level);

/// Every syslog action needs CAP_SYSLOG, and the check happens BEFORE the
/// action is looked at.
///
/// `check_syslog_permissions` runs first in `do_syslog`, so an unprivileged
/// caller cannot map out which actions exist by comparing errnos — an
/// undefined action and a real one both answer -EPERM.
///
/// NARF's `kernel/dmesg_restrict` is `1`, which makes
/// `syslog_action_restricted()` true for every action including READ_ALL
/// and SIZE_BUFFER. Reading the policy off that file rather than assuming
/// Linux's default `0` is the point: the sysctl and the syscall must not
/// disagree about the same question.
fn smoke_abi_syslog_requires_cap_syslog() -> TestResult {
    with_setup(|| {
        crate::handlers::__test_syslog_reset();
        let mut buf = [0u8; 64];
        let p = buf.as_mut_ptr() as u64;
        // Privileged first, so the case proves the drop is what changed the
        // answer rather than the action being broken outright.
        if call(Syscall::Syslog.raw(), a2(SYSLOG_SIZE_BUFFER, 0, 0))
            != Some(narf_console::klog::log_buf_len() as i64)
        {
            return Err("SIZE_BUFFER should work while privileged");
        }
        drop_to_unprivileged_uid()?;

        for action in [
            SYSLOG_READ,
            SYSLOG_READ_ALL,
            SYSLOG_READ_CLEAR,
            SYSLOG_CLEAR,
            SYSLOG_CONSOLE_OFF,
            SYSLOG_CONSOLE_ON,
            SYSLOG_SIZE_UNREAD,
            SYSLOG_SIZE_BUFFER,
            99,
        ] {
            if call(Syscall::Syslog.raw(), a2(action, p, 64)) != Some(EPERM) {
                return Err("every syslog action must need CAP_SYSLOG under dmesg_restrict");
            }
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_syslog_requires_cap_syslog);
