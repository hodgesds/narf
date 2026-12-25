// SPDX-License-Identifier: MIT OR Apache-2.0
//! Linux-ABI binding for the production restore backend:
//! raw x86_64 syscalls, no libc (the restorer is a
//! Linux-ABI process, on NARF after kexec or on a Linux
//! host for fixtures, and this crate is `no_std`).
//!
//! Shape: the parent forks; the child — a copy of the
//! restorer holding the validated plan and payload — blocks
//! on a control pipe and executes exactly one executor step
//! per command, acknowledging each before the parent issues
//! the next. Restored code runs only after the resume
//! command's trampoline `rt_sigreturn`s into it. On any
//! step failure the child unwinds what it did (mapped-file
//! unmap/close, socket close/unlink) and reports the error;
//! the parent then kills and reaps it. No partial tree is
//! left running, bound, or unreaped.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use super::{
    build_fpstate, build_trampoline, effective_blk_sigset, validate_payload, ProductionError,
    RestorePayload, XsaveComponent,
};
use crate::executor::RestoreBackend;
use crate::mapped_exec::{LinuxMappedFileOs, MappedExecJournal, MappedExecState};
use crate::mm_core::CallerCreds;
use crate::restore::RestorePlan;
use crate::restorer::{
    build_sigreturn_frame, validate_frame_placement, RestorerInput, RESTORER_STUB,
};
use crate::socket_exec::{create_one_socket, unwind_sockets, LinuxSocketOs, SocketExecJournal};
use crate::sockets::PlannedSocket;
use crate::FdType;

// Syscall numbers (x86_64).
const SYS_READ: i64 = 0;
const SYS_WRITE: i64 = 1;
const SYS_OPEN: i64 = 2;
const SYS_CLOSE: i64 = 3;
const SYS_MMAP: i64 = 9;
const SYS_MPROTECT: i64 = 10;
const SYS_MUNMAP: i64 = 11;
const SYS_RT_SIGACTION: i64 = 13;
const SYS_RT_SIGPROCMASK: i64 = 14;
const SYS_FORK: i64 = 57;
const SYS_WAIT4: i64 = 61;
const SYS_KILL: i64 = 62;
const SYS_FCNTL: i64 = 72;
const SYS_GETUID: i64 = 102;
const SYS_GETGID: i64 = 104;
const SYS_GETGROUPS: i64 = 115;
const SYS_PRCTL: i64 = 157;
const SYS_SET_TID_ADDRESS: i64 = 218;
const SYS_SET_ROBUST_LIST: i64 = 273;
const SYS_DUP3: i64 = 292;
const SYS_PIPE2: i64 = 293;
const SYS_SIGALTSTACK: i64 = 131;
const SYS_BRK: i64 = 12;
const SYS_CLOSE_RANGE: i64 = 436;
const SYS_EXIT_GROUP: i64 = 231;

const O_RDONLY: i64 = 0;
const O_CLOEXEC: i64 = 0o2_000_000;
const F_GETFD: i64 = 1;
const F_GETFL: i64 = 3;
const F_SETFL: i64 = 4;
const F_DUPFD_CLOEXEC: i64 = 1030;
const PROT_READ: i64 = 1;
const PROT_WRITE: i64 = 2;
const PROT_EXEC: i64 = 4;
const MAP_PRIVATE: i64 = 0x02;
const MAP_ANONYMOUS: i64 = 0x20;
const SIGKILL: i64 = 9;
const WNOHANG: i64 = 1;
const ECHILD: i32 = 10;
const EINTR: i32 = 4;

// Control commands, parent -> child: [cmd u8][arg u32 LE].
const CMD_STDIO: u8 = 1;
const CMD_OPEN: u8 = 2;
const CMD_MAP: u8 = 3;
const CMD_POPULATE: u8 = 4;
const CMD_SOCKET: u8 = 5;
const CMD_SIGNALS: u8 = 6;
const CMD_RESUME: u8 = 7;

fn syscall(nr: i64, a1: i64, a2: i64, a3: i64, a4: i64, a5: i64, a6: i64) -> i64 {
    let ret: i64;
    // SAFETY: inline `syscall` with the x86_64 Linux calling
    // convention (nr in rax, args rdi/rsi/rdx/r10/r8/r9,
    // rcx/r11 clobbered). Callers pass only values/pointers
    // valid for the named syscall for the call's duration.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a1,
            in("rsi") a2,
            in("rdx") a3,
            in("r10") a4,
            in("r8") a5,
            in("r9") a6,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

fn check(op: &'static str, ret: i64) -> Result<i64, ProductionError> {
    if (-4095..0).contains(&ret) {
        Err(ProductionError::Os {
            op,
            errno: (-ret) as i32,
        })
    } else {
        Ok(ret)
    }
}

fn errno_of(ret: i64) -> i32 {
    if (-4095..0).contains(&ret) {
        (-ret) as i32
    } else {
        0
    }
}

fn write_all(fd: i32, bytes: &[u8]) -> Result<(), ProductionError> {
    let mut done = 0;
    while done < bytes.len() {
        let ret = syscall(
            SYS_WRITE,
            i64::from(fd),
            bytes[done..].as_ptr() as i64,
            (bytes.len() - done) as i64,
            0,
            0,
            0,
        );
        if errno_of(ret) == EINTR {
            continue;
        }
        let n = check("write control pipe", ret)? as usize;
        if n == 0 {
            return Err(ProductionError::Os {
                op: "write control pipe",
                errno: 28,
            });
        }
        done += n;
    }
    Ok(())
}

/// Read exactly `buf.len()` bytes; `Ok(false)` on clean EOF
/// before the first byte.
fn read_exact(fd: i32, buf: &mut [u8]) -> Result<bool, ProductionError> {
    let mut done = 0;
    while done < buf.len() {
        let ret = syscall(
            SYS_READ,
            i64::from(fd),
            buf[done..].as_mut_ptr() as i64,
            (buf.len() - done) as i64,
            0,
            0,
            0,
        );
        if errno_of(ret) == EINTR {
            continue;
        }
        let n = check("read control pipe", ret)? as usize;
        if n == 0 {
            if done == 0 {
                return Ok(false);
            }
            return Err(ProductionError::Refused(String::from(
                "control pipe closed mid-message",
            )));
        }
        done += n;
    }
    Ok(true)
}

fn close_fd(fd: i32) {
    if fd >= 0 {
        let _ = syscall(SYS_CLOSE, i64::from(fd), 0, 0, 0, 0, 0);
    }
}

/// Move `fd` to the first free number >= `floor` with
/// CLOEXEC, closing the original. Used for control fds so
/// they can never collide with a restored or temp fd.
fn move_fd_at_least(fd: i32, floor: u32) -> Result<i32, ProductionError> {
    let ret = syscall(
        SYS_FCNTL,
        i64::from(fd),
        F_DUPFD_CLOEXEC,
        i64::from(floor),
        0,
        0,
        0,
    );
    let new = check("place control fd", ret)? as i32;
    close_fd(fd);
    Ok(new)
}

/// Duplicate `fd` to the first free number >= `floor`
/// with CLOEXEC, for placing stdio sources clear of
/// restored and temp fds before constructing a payload.
/// The original fd stays open; the caller owns both.
pub fn dup_fd_at_least(fd: u32, floor: u32) -> Result<u32, ProductionError> {
    let ret = syscall(
        SYS_FCNTL,
        i64::from(fd),
        F_DUPFD_CLOEXEC,
        i64::from(floor),
        0,
        0,
        0,
    );
    Ok(check("duplicate fd", ret)? as u32)
}

/// The restorer's own creds for [`RestorePayload::caller`]:
/// real uid/gid and the effective capability set from
/// `/proc/self/status` (`CapEff`, hex, low word first).
pub fn host_caller_creds() -> CallerCreds {
    let uid = syscall(SYS_GETUID, 0, 0, 0, 0, 0, 0) as u32;
    let gid = syscall(SYS_GETGID, 0, 0, 0, 0, 0, 0) as u32;
    let mut cap_eff = Vec::new();
    if let Ok(status) = read_proc_file(b"/proc/self/status\0") {
        if let Some(line) = status
            .split(|b| *b == b'\n')
            .find(|l| l.starts_with(b"CapEff:"))
        {
            let hex: Vec<u8> = line
                .iter()
                .copied()
                .filter(|b| b.is_ascii_hexdigit())
                .collect();
            // CapEff is printed most-significant nibble
            // first; fold into u32 words low-first.
            let mut value: u128 = 0;
            for digit in &hex {
                let d = (*digit as char).to_digit(16).unwrap_or(0);
                value = (value << 4) | u128::from(d);
            }
            cap_eff.push(value as u32);
            cap_eff.push((value >> 32) as u32);
            while cap_eff.last() == Some(&0) && cap_eff.len() > 1 {
                cap_eff.pop();
            }
        }
    }
    CallerCreds { uid, gid, cap_eff }
}

/// Supplementary groups the restorer holds, for
/// [`RestorePayload::caller_groups`].
pub fn host_caller_groups() -> Vec<u32> {
    let n = syscall(SYS_GETGROUPS, 0, 0, 0, 0, 0, 0);
    if n <= 0 {
        return Vec::new();
    }
    let mut groups = alloc::vec![0u32; n as usize];
    let got = syscall(SYS_GETGROUPS, n, groups.as_mut_ptr() as i64, 0, 0, 0, 0);
    if got < 0 {
        return Vec::new();
    }
    groups.truncate(got as usize);
    groups
}

fn read_proc_file(path: &[u8]) -> Result<Vec<u8>, ProductionError> {
    let fd = check(
        "open proc file",
        syscall(
            SYS_OPEN,
            path.as_ptr() as i64,
            O_RDONLY | O_CLOEXEC,
            0,
            0,
            0,
            0,
        ),
    )? as i32;
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let ret = syscall(
            SYS_READ,
            i64::from(fd),
            buf.as_mut_ptr() as i64,
            buf.len() as i64,
            0,
            0,
            0,
        );
        if errno_of(ret) == EINTR {
            continue;
        }
        match check("read proc file", ret) {
            Ok(0) => break,
            Ok(n) => out.extend_from_slice(&buf[..n as usize]),
            Err(e) => {
                close_fd(fd);
                return Err(e);
            }
        }
    }
    close_fd(fd);
    Ok(out)
}

fn cpuid(leaf: u32, subleaf: u32) -> (u32, u32, u32, u32) {
    let (eax, ebx, ecx, edx): (u32, u32, u32, u32);
    // SAFETY: `cpuid` with the given leaf/subleaf; rbx is
    // preserved by saving it around the instruction (the
    // compiler reserves rbx). No memory is touched.
    unsafe {
        core::arch::asm!(
            "push rbx",
            "cpuid",
            "mov {ebx_out:e}, ebx",
            "pop rbx",
            inout("eax") leaf => eax,
            inout("ecx") subleaf => ecx,
            ebx_out = out(reg) ebx,
            out("edx") edx,
            options(nostack),
        );
    }
    (eax, ebx, ecx, edx)
}

/// The XSAVE component mask this CPU can install: CPUID
/// leaf 0xD valid bits intersected with XCR0 (state the OS
/// has enabled). Without OSXSAVE only the legacy x87/SSE
/// state is installable.
pub fn host_supported_xstate_bv() -> u64 {
    let (_, _, ecx1, _) = cpuid(1, 0);
    if ecx1 & (1 << 27) == 0 {
        return 0x3; // no OSXSAVE: FXSAVE state only
    }
    let (eax, _, _, edx) = cpuid(0xD, 0);
    let valid = u64::from(eax) | (u64::from(edx) << 32);
    let (xcr0_lo, xcr0_hi): (u32, u32);
    // SAFETY: `xgetbv` with ecx=0 reads XCR0; OSXSAVE was
    // just verified, so the instruction cannot #UD.
    unsafe {
        core::arch::asm!(
            "xgetbv",
            in("ecx") 0u32,
            out("eax") xcr0_lo,
            out("edx") xcr0_hi,
            options(nostack, nomem),
        );
    }
    valid & (u64::from(xcr0_lo) | (u64::from(xcr0_hi) << 32))
}

/// XSAVE component placements this CPU reports (CPUID leaf
/// 0xD subleaves), for [`RestorePayload::xsave_components`].
pub fn host_xsave_components() -> Vec<XsaveComponent> {
    let mut out = Vec::new();
    for bit in 2..64u32 {
        let (size, offset, _, _) = cpuid(0xD, bit);
        if size != 0 {
            out.push(XsaveComponent { bit, offset, size });
        }
    }
    out
}

/// How the restored child ended, from `wait4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChildExit {
    Exited(i32),
    Signaled(i32),
    /// Already reaped (e.g. SIGCHLD was ignored by an
    /// ancestor disposition the fork check could not see).
    AlreadyReaped,
}

impl fmt::Display for ChildExit {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exited(code) => write!(f, "exited with status {code}"),
            Self::Signaled(sig) => write!(f, "killed by signal {sig}"),
            Self::AlreadyReaped => write!(f, "already reaped"),
        }
    }
}

/// The production [`RestoreBackend`]: forks the stopped
/// child and drives it through the executor steps. After a
/// successful resume the child is the caller's restored
/// task: [`ProductionBackend::wait`] reaps it. Dropping the
/// backend before resume kills and reaps the child; dropping
/// it after resume without waiting leaves the task running
/// (and a zombie once it exits) — call `wait`.
#[derive(Debug)]
pub struct ProductionBackend {
    payload: Option<RestorePayload>,
    plan: Option<RestorePlan>,
    child_pid: Option<i32>,
    cmd_fd: Option<i32>,
    ack_fd: Option<i32>,
    resumed: bool,
    exit: Option<ChildExit>,
}

impl ProductionBackend {
    pub fn new(payload: RestorePayload) -> Self {
        Self {
            payload: Some(payload),
            plan: None,
            child_pid: None,
            cmd_fd: None,
            ack_fd: None,
            resumed: false,
            exit: None,
        }
    }

    /// Pid of the forked child (renumbered; the plan's
    /// `image_pid` is the checkpointed pid), once forked.
    pub fn child_pid(&self) -> Option<i32> {
        self.child_pid
    }

    /// Whether resume completed and the child is running
    /// restored code.
    pub fn resumed(&self) -> bool {
        self.resumed
    }

    /// Block until the child exits and reap it. Valid after
    /// resume (the restored task's exit) and after a kill.
    pub fn wait(&mut self) -> Result<ChildExit, ProductionError> {
        if let Some(exit) = self.exit {
            return Ok(exit);
        }
        let pid = self
            .child_pid
            .ok_or_else(|| ProductionError::Refused(String::from("no child has been forked")))?;
        let exit = reap(pid, false)?;
        self.exit = Some(exit);
        Ok(exit)
    }

    fn command(&mut self, step: &'static str, cmd: u8, arg: u32) -> Result<(), ProductionError> {
        let cmd_fd = self
            .cmd_fd
            .ok_or_else(|| ProductionError::Refused(String::from("restore child is not forked")))?;
        let ack_fd = self
            .ack_fd
            .ok_or_else(|| ProductionError::Refused(String::from("restore child is not forked")))?;
        let mut msg = [0u8; 5];
        msg[0] = cmd;
        msg[1..].copy_from_slice(&arg.to_le_bytes());
        write_all(cmd_fd, &msg).map_err(|e| ProductionError::Child {
            step,
            message: alloc::format!("{e}"),
        })?;
        // Ack: status byte; on failure a u16 length and the
        // child's error message follow. Resume success is
        // the trampoline's single zero byte.
        let mut status = [0u8; 1];
        if !read_exact(ack_fd, &mut status)? {
            return Err(ProductionError::Child {
                step,
                message: String::from("child closed the control pipe without acknowledging"),
            });
        }
        if status[0] == 0 {
            return Ok(());
        }
        let mut len = [0u8; 2];
        let _ = read_exact(ack_fd, &mut len);
        let mut message = alloc::vec![0u8; usize::from(u16::from_le_bytes(len))];
        let _ = read_exact(ack_fd, &mut message);
        Err(ProductionError::Child {
            step,
            message: String::from_utf8_lossy(&message).into_owned(),
        })
    }
}

fn reap(pid: i32, nohang: bool) -> Result<ChildExit, ProductionError> {
    loop {
        let mut status: i32 = 0;
        let ret = syscall(
            SYS_WAIT4,
            i64::from(pid),
            &mut status as *mut i32 as i64,
            if nohang { WNOHANG } else { 0 },
            0,
            0,
            0,
        );
        if errno_of(ret) == EINTR {
            continue;
        }
        if errno_of(ret) == ECHILD {
            return Ok(ChildExit::AlreadyReaped);
        }
        let got = check("wait for restore child", ret)?;
        if got == 0 {
            return Ok(ChildExit::AlreadyReaped);
        }
        // wait status: low 7 bits signal (0 = exited),
        // next byte exit code.
        let sig = status & 0x7f;
        return Ok(if sig == 0 {
            ChildExit::Exited((status >> 8) & 0xff)
        } else {
            ChildExit::Signaled(sig)
        });
    }
}

/// Refuse restored VMAs overlapping this process's own
/// mappings: the child is a copy of the restorer and must
/// keep executing its own code/heap/stack until sigreturn,
/// so mapping over them would destroy the restorer
/// mid-restore. Named refusal before the fork.
fn check_vma_overlap(plan: &RestorePlan) -> Result<(), ProductionError> {
    let maps = read_proc_file(b"/proc/self/maps\0")?;
    let text = String::from_utf8_lossy(&maps);
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for line in text.lines() {
        let Some(range) = line.split_whitespace().next() else {
            continue;
        };
        let Some((start, end)) = range.split_once('-') else {
            continue;
        };
        if let (Ok(start), Ok(end)) = (u64::from_str_radix(start, 16), u64::from_str_radix(end, 16))
        {
            ranges.push((start, end));
        }
    }
    for vma in &plan.mapped_files.vmas {
        if vma.backing == crate::mapped_files::VmaBacking::KernelProvided {
            continue;
        }
        for (start, end) in &ranges {
            if vma.start < *end && *start < vma.end {
                return Err(ProductionError::Refused(alloc::format!(
                    "restored VMA [{:#x}, {:#x}) overlaps restorer mapping \
                     [{start:#x}, {end:#x}); the restorer cannot map over itself",
                    vma.start,
                    vma.end
                )));
            }
        }
    }
    Ok(())
}

/// SIGCHLD must not be ignored, or the kernel auto-reaps
/// the child and neither kill nor wait can account for it.
fn check_sigchld() -> Result<(), ProductionError> {
    // struct kernel_sigaction: handler, flags, restorer, mask[2].
    let mut old = [0u64; 5];
    let ret = syscall(
        SYS_RT_SIGACTION,
        17, // SIGCHLD
        0,
        old.as_mut_ptr() as i64,
        8, // sizeof kernel sigset
        0,
        0,
    );
    check("query SIGCHLD disposition", ret)?;
    if old[0] == 1 {
        return Err(ProductionError::Refused(String::from(
            "SIGCHLD is SIG_IGN in the restorer; the restore child would be \
             auto-reaped and could not be accounted for",
        )));
    }
    Ok(())
}

impl RestoreBackend for ProductionBackend {
    type Error = ProductionError;

    fn fork_stopped_child(&mut self, plan: &RestorePlan) -> Result<(), ProductionError> {
        if self.child_pid.is_some() {
            return Err(ProductionError::Refused(String::from(
                "production backend already forked a child",
            )));
        }
        let payload = self.payload.take().ok_or_else(|| {
            ProductionError::Refused(String::from("production backend payload already consumed"))
        })?;
        // Everything decidable is decided before the fork:
        // a refusal here leaves no child and no partial tree.
        validate_payload(plan, &payload)?;
        check_vma_overlap(plan)?;
        check_sigchld()?;
        self.plan = Some(plan.clone());

        // Control pipes, placed above every restored, temp
        // and stdio-source fd.
        let mut floor = 3u32;
        for entry in &plan.stdio {
            floor = floor.max(entry.fd + 1);
        }
        for socket in &plan.sockets.sockets {
            floor = floor.max(socket.fd + 1);
        }
        for source in &payload.stdio_sources {
            floor = floor.max(source.source_fd + 1);
        }
        for op in &plan.seams {
            match op {
                crate::restore_seams::SeamOp::CreateUnlinkedGhost { temp_fd, .. }
                | crate::restore_seams::SeamOp::OpenMappedFile { temp_fd, .. }
                | crate::restore_seams::SeamOp::CreateAnonShared { temp_fd, .. } => {
                    floor = floor.max(temp_fd + 1);
                }
                _ => {}
            }
        }
        let mut cmd_pipe = [0i32; 2];
        check(
            "create control pipe",
            syscall(
                SYS_PIPE2,
                cmd_pipe.as_mut_ptr() as i64,
                O_CLOEXEC,
                0,
                0,
                0,
                0,
            ),
        )?;
        let mut ack_pipe = [0i32; 2];
        if let Err(e) = check(
            "create control pipe",
            syscall(
                SYS_PIPE2,
                ack_pipe.as_mut_ptr() as i64,
                O_CLOEXEC,
                0,
                0,
                0,
                0,
            ),
        ) {
            close_fd(cmd_pipe[0]);
            close_fd(cmd_pipe[1]);
            return Err(e);
        }
        let pid = syscall(SYS_FORK, 0, 0, 0, 0, 0, 0);
        if pid < 0 {
            for fd in [cmd_pipe[0], cmd_pipe[1], ack_pipe[0], ack_pipe[1]] {
                close_fd(fd);
            }
            return Err(ProductionError::Os {
                op: "fork restore child",
                errno: errno_of(pid),
            });
        }
        if pid == 0 {
            // Child: never returns. Close the parent ends,
            // place control fds above the restored space,
            // and serve commands.
            close_fd(cmd_pipe[1]);
            close_fd(ack_pipe[0]);
            let cmd_fd = move_fd_at_least(cmd_pipe[0], floor).unwrap_or(cmd_pipe[0]);
            let ack_fd = move_fd_at_least(ack_pipe[1], floor + 1).unwrap_or(ack_pipe[1]);
            child_main(plan.clone(), payload, cmd_fd, ack_fd);
        }
        // Parent.
        close_fd(cmd_pipe[0]);
        close_fd(ack_pipe[1]);
        self.child_pid = Some(pid as i32);
        self.cmd_fd = Some(move_fd_at_least(cmd_pipe[1], floor)?);
        self.ack_fd = Some(move_fd_at_least(ack_pipe[0], floor + 1)?);
        Ok(())
    }

    fn install_stdio(&mut self, fd: u32, _fd_type: FdType) -> Result<(), ProductionError> {
        self.command("install stdio", CMD_STDIO, fd)
    }

    fn open_mapped_files(&mut self, _plan: &RestorePlan) -> Result<(), ProductionError> {
        self.command("open mapped files", CMD_OPEN, 0)
    }

    fn map_vmas(&mut self, _plan: &RestorePlan) -> Result<(), ProductionError> {
        self.command("map VMAs", CMD_MAP, 0)
    }

    fn populate_pages(&mut self, _plan: &RestorePlan) -> Result<(), ProductionError> {
        self.command("populate pages", CMD_POPULATE, 0)
    }

    fn create_socket(&mut self, socket: &PlannedSocket) -> Result<(), ProductionError> {
        self.command("create socket", CMD_SOCKET, socket.fd)
    }

    fn install_signals(&mut self, _plan: &RestorePlan) -> Result<(), ProductionError> {
        self.command("install signals", CMD_SIGNALS, 0)
    }

    fn resume_at_saved_rip(&mut self, _plan: &RestorePlan) -> Result<(), ProductionError> {
        self.command("resume at saved RIP", CMD_RESUME, 0)?;
        self.resumed = true;
        // Control ends are closed by the trampoline in the
        // child; close ours so the restored task holds no
        // restorer pipe.
        if let Some(fd) = self.cmd_fd.take() {
            close_fd(fd);
        }
        if let Some(fd) = self.ack_fd.take() {
            close_fd(fd);
        }
        Ok(())
    }

    fn kill_child(&mut self) {
        if let Some(fd) = self.cmd_fd.take() {
            close_fd(fd);
        }
        if let Some(fd) = self.ack_fd.take() {
            close_fd(fd);
        }
        if let Some(pid) = self.child_pid {
            if self.exit.is_none() {
                let _ = syscall(SYS_KILL, i64::from(pid), SIGKILL, 0, 0, 0, 0);
                if let Ok(exit) = reap(pid, false) {
                    self.exit = Some(exit);
                }
            }
        }
    }
}

impl Drop for ProductionBackend {
    fn drop(&mut self) {
        // Before resume the child is ours to account for;
        // after resume it is the caller's restored task.
        if !self.resumed && self.child_pid.is_some() && self.exit.is_none() {
            self.kill_child();
        }
    }
}

// ---------------------------------------------------------------- child

struct Child {
    plan: RestorePlan,
    payload: RestorePayload,
    cmd_fd: i32,
    ack_fd: i32,
    mapped: Option<MappedExecState>,
    mapped_journal: MappedExecJournal,
    socket_journal: SocketExecJournal,
    stdio_done: Vec<u32>,
}

fn child_exit(code: i32) -> ! {
    let _ = syscall(SYS_EXIT_GROUP, i64::from(code), 0, 0, 0, 0, 0);
    loop {
        core::hint::spin_loop();
    }
}

fn child_main(plan: RestorePlan, payload: RestorePayload, cmd_fd: i32, ack_fd: i32) -> ! {
    // Reset inherited signal state: dispositions to SIG_DFL
    // and an empty mask, so nothing the restorer had set
    // leaks into the restored task or blocks the control
    // loop. Recorded actions/mask install at their steps.
    for signo in 1..=64i64 {
        if signo == 9 || signo == 19 {
            continue;
        }
        let action = [0u64; 5];
        let _ = syscall(SYS_RT_SIGACTION, signo, action.as_ptr() as i64, 0, 8, 0, 0);
    }
    let empty_mask: u64 = 0;
    let _ = syscall(
        SYS_RT_SIGPROCMASK,
        2, // SIG_SETMASK
        &empty_mask as *const u64 as i64,
        0,
        8,
        0,
        0,
    );
    let mut child = Child {
        plan,
        payload,
        cmd_fd,
        ack_fd,
        mapped: None,
        mapped_journal: MappedExecJournal::default(),
        socket_journal: SocketExecJournal::default(),
        stdio_done: Vec::new(),
    };
    loop {
        let mut msg = [0u8; 5];
        match read_exact(cmd_fd, &mut msg) {
            Ok(true) => {}
            // Parent gone or pipe broken: no partial tree
            // outlives the restorer.
            _ => {
                child.unwind();
                child_exit(71);
            }
        }
        let arg = u32::from_le_bytes(msg[1..].try_into().unwrap());
        let result = child.dispatch(msg[0], arg);
        match result {
            Ok(()) => {
                if msg[0] == CMD_RESUME {
                    // dispatch(CMD_RESUME) never returns Ok:
                    // the trampoline acks and sigreturns.
                    child_exit(72);
                }
                if write_all(ack_fd, &[0]).is_err() {
                    child.unwind();
                    child_exit(71);
                }
            }
            Err(e) => {
                child.unwind();
                let message = alloc::format!("{e}");
                let bytes = message.as_bytes();
                let len = bytes.len().min(1024);
                let mut ack = Vec::with_capacity(3 + len);
                ack.push(1);
                ack.extend_from_slice(&(len as u16).to_le_bytes());
                ack.extend_from_slice(&bytes[..len]);
                let _ = write_all(ack_fd, &ack);
                child_exit(70);
            }
        }
    }
}

impl Child {
    fn unwind(&mut self) {
        if let Some(mapped) = &mut self.mapped {
            let mut os = LinuxMappedFileOs;
            mapped.unwind(&mut os, &mut self.mapped_journal);
        }
        let mut os = LinuxSocketOs;
        unwind_sockets(&self.plan, &mut os, &mut self.socket_journal);
    }

    fn dispatch(&mut self, cmd: u8, arg: u32) -> Result<(), ProductionError> {
        match cmd {
            CMD_STDIO => self.install_stdio(arg),
            CMD_OPEN => {
                let mut state = MappedExecState::prepare::<crate::mapped_exec::LinuxError>(
                    &self.plan,
                    &self.payload.ghosts,
                    &self.payload.population,
                    &self.payload.pages,
                )
                .map_err(|e| ProductionError::Refused(alloc::format!("{e}")))?;
                let mut os = LinuxMappedFileOs;
                let result = state.open_phase(
                    &self.plan,
                    &self.payload.ghosts,
                    &mut os,
                    &mut self.mapped_journal,
                );
                self.mapped = Some(state);
                result.map_err(|e| ProductionError::Refused(alloc::format!("{e}")))
            }
            CMD_MAP => {
                let state = self.mapped.as_mut().ok_or_else(|| {
                    ProductionError::Refused(String::from("map step before open step"))
                })?;
                let mut os = LinuxMappedFileOs;
                state
                    .map_phase(&self.plan, &mut os, &mut self.mapped_journal)
                    .map_err(|e| ProductionError::Refused(alloc::format!("{e}")))
            }
            CMD_POPULATE => {
                let state = self.mapped.as_mut().ok_or_else(|| {
                    ProductionError::Refused(String::from("populate step before open step"))
                })?;
                let mut os = LinuxMappedFileOs;
                state
                    .populate_phase(
                        &self.plan,
                        &self.payload.population,
                        &self.payload.pages,
                        &mut os,
                        &mut self.mapped_journal,
                    )
                    .map_err(|e| ProductionError::Refused(alloc::format!("{e}")))
            }
            CMD_SOCKET => {
                let socket = self
                    .plan
                    .sockets
                    .sockets
                    .iter()
                    .find(|s| s.fd == arg)
                    .cloned()
                    .ok_or_else(|| {
                        ProductionError::Refused(alloc::format!(
                            "create-socket step for unplanned fd {arg}"
                        ))
                    })?;
                let mut os = LinuxSocketOs;
                create_one_socket(&socket, &mut os, &mut self.socket_journal)
                    .map_err(|e| ProductionError::Refused(alloc::format!("{e}")))
            }
            CMD_SIGNALS => self.install_signals(),
            CMD_RESUME => self.resume(),
            other => Err(ProductionError::Refused(alloc::format!(
                "unknown control command {other}"
            ))),
        }
    }

    fn install_stdio(&mut self, fd: u32) -> Result<(), ProductionError> {
        let entry = self
            .plan
            .stdio
            .iter()
            .find(|e| e.fd == fd)
            .cloned()
            .ok_or_else(|| {
                ProductionError::Refused(alloc::format!("stdio step for unplanned fd {fd}"))
            })?;
        let source = self
            .payload
            .stdio_sources
            .iter()
            .find(|s| s.fd == fd)
            .map(|s| s.source_fd)
            .ok_or_else(|| {
                ProductionError::Refused(alloc::format!("no source supplied for stdio fd {fd}"))
            })?;
        // Source must be open; dup3 onto the recorded number
        // with the recorded cloexec bit, then apply the
        // recorded append/nonblock status flags.
        check(
            "check stdio source",
            syscall(SYS_FCNTL, i64::from(source), F_GETFD, 0, 0, 0, 0),
        )?;
        let cloexec = if entry.flags & 0o2_000_000 != 0 {
            O_CLOEXEC
        } else {
            0
        };
        check(
            "install stdio fd",
            syscall(SYS_DUP3, i64::from(source), i64::from(fd), cloexec, 0, 0, 0),
        )?;
        let status_flags = i64::from(entry.flags & (0o2000 | 0o4000));
        if status_flags != 0 {
            let current = check(
                "read stdio status flags",
                syscall(SYS_FCNTL, i64::from(fd), F_GETFL, 0, 0, 0, 0),
            )?;
            check(
                "apply stdio status flags",
                syscall(
                    SYS_FCNTL,
                    i64::from(fd),
                    F_SETFL,
                    current | status_flags,
                    0,
                    0,
                    0,
                ),
            )?;
        }
        self.stdio_done.push(fd);
        // Close the source once no remaining stdio fd needs
        // it, so the restored table holds no restorer fd.
        let still_needed = self
            .payload
            .stdio_sources
            .iter()
            .any(|s| s.source_fd == source && !self.stdio_done.contains(&s.fd));
        if !still_needed {
            close_fd(source as i32);
        }
        Ok(())
    }

    fn install_signals(&mut self) -> Result<(), ProductionError> {
        let core = &self.payload.core;
        if let Some(task) = &core.task_core {
            for (i, action) in task.sigactions.iter().enumerate() {
                let signo = i as i64 + 1;
                if signo == 9 || signo == 19 {
                    continue;
                }
                // kernel_sigaction: handler, flags, restorer,
                // mask[2] (one u64 used at sigset size 8).
                let kernel_action: [u64; 5] = [
                    action.handler,
                    action.flags,
                    action.restorer,
                    action.mask,
                    0,
                ];
                check(
                    "install sigaction",
                    syscall(
                        SYS_RT_SIGACTION,
                        signo,
                        kernel_action.as_ptr() as i64,
                        0,
                        8,
                        0,
                        0,
                    ),
                )?;
            }
            if let Some(subreaper) = task.child_subreaper {
                check(
                    "set child subreaper",
                    syscall(
                        SYS_PRCTL,
                        36, // PR_SET_CHILD_SUBREAPER
                        i64::from(subreaper),
                        0,
                        0,
                        0,
                        0,
                    ),
                )?;
            }
        }
        if let Some(thread) = &core.thread_core {
            if let Some((sp, size, flags)) = thread.sas {
                let stack: [u64; 3] = [sp, u64::from(flags), size];
                check(
                    "install alternate signal stack",
                    syscall(SYS_SIGALTSTACK, stack.as_ptr() as i64, 0, 0, 0, 0, 0),
                )?;
            }
            if let Some(pdeath) = thread.pdeath_sig {
                if pdeath != 0 {
                    check(
                        "set parent-death signal",
                        syscall(
                            SYS_PRCTL,
                            1, // PR_SET_PDEATHSIG
                            i64::from(pdeath),
                            0,
                            0,
                            0,
                            0,
                        ),
                    )?;
                }
            }
            if let Some(creds) = &thread.creds {
                if creds.no_new_privs == Some(1) {
                    check(
                        "set no-new-privs",
                        syscall(SYS_PRCTL, 38, 1, 0, 0, 0, 0), // PR_SET_NO_NEW_PRIVS
                    )?;
                }
            }
            if thread.futex_rla != 0 {
                check(
                    "set robust futex list",
                    syscall(
                        SYS_SET_ROBUST_LIST,
                        thread.futex_rla as i64,
                        i64::from(thread.futex_rla_len),
                        0,
                        0,
                        0,
                        0,
                    ),
                )?;
            }
        }
        if core.thread_info.clear_tid_addr != 0 {
            let _ = syscall(
                SYS_SET_TID_ADDRESS,
                core.thread_info.clear_tid_addr as i64,
                0,
                0,
                0,
                0,
                0,
            );
        }
        if let Some(dumpable) = self.payload.mm.dumpable {
            check(
                "set dumpable",
                syscall(SYS_PRCTL, 4, i64::from(dumpable), 0, 0, 0, 0), // PR_SET_DUMPABLE
            )?;
        }
        if let Some(thp_disabled) = self.payload.mm.thp_disabled {
            check(
                "set THP disable",
                syscall(
                    SYS_PRCTL,
                    41, // PR_SET_THP_DISABLE
                    i64::from(thp_disabled),
                    0,
                    0,
                    0,
                    0,
                ),
            )?;
        }
        if self.payload.mm.brk > self.payload.mm.start_brk {
            let got = syscall(SYS_BRK, self.payload.mm.brk as i64, 0, 0, 0, 0, 0);
            if got as u64 != self.payload.mm.brk {
                return Err(ProductionError::Refused(alloc::format!(
                    "brk({:#x}) settled at {got:#x}; heap break not restored",
                    self.payload.mm.brk
                )));
            }
        }
        Ok(())
    }

    /// Final step: build the restorer blob, close every fd
    /// the image does not restore, and jump to the
    /// trampoline. Never returns on success.
    fn resume(&mut self) -> Result<(), ProductionError> {
        // Two scratch pages: frame+fpstate (RW), trampoline
        // + stub (RX after write). Never RWX.
        let scratch = check(
            "map restorer blob",
            syscall(
                SYS_MMAP,
                0,
                8192,
                PROT_READ | PROT_WRITE,
                MAP_PRIVATE | MAP_ANONYMOUS,
                -1,
                0,
            ),
        )? as u64;
        for vma in &self.plan.mapped_files.vmas {
            if scratch < vma.end && vma.start < scratch + 8192 {
                let _ = syscall(SYS_MUNMAP, scratch as i64, 8192, 0, 0, 0, 0);
                return Err(ProductionError::Refused(alloc::format!(
                    "restorer blob at {scratch:#x} overlaps restored VMA \
                     [{:#x}, {:#x})",
                    vma.start,
                    vma.end
                )));
            }
        }
        let frame_addr = scratch;
        let fpstate_addr = scratch + 1024;
        let ack_byte_addr = scratch + 2048;
        let trampoline_addr = scratch + 4096;
        let stub_addr = scratch + 4096 + 512;
        validate_frame_placement(frame_addr, stub_addr)
            .map_err(|e| ProductionError::Refused(alloc::format!("{e}")))?;
        let fpstate = build_fpstate(&self.payload.core, &self.payload.xsave_components)?;
        if fpstate.len() > 3072 {
            return Err(ProductionError::Refused(alloc::format!(
                "FPU state area is {} bytes, over the restorer blob page budget",
                fpstate.len()
            )));
        }
        let frame = build_sigreturn_frame(&RestorerInput {
            regs: &self.payload.core.thread_info.gpregs,
            blk_sigset: effective_blk_sigset(&self.payload.core),
            fpstate_addr,
            restorer_addr: stub_addr,
        })
        .map_err(|e| ProductionError::Refused(alloc::format!("{e}")))?;
        let regs = &self.payload.core.thread_info.gpregs;
        let trampoline = build_trampoline(
            regs.fs_base,
            regs.gs_base,
            self.ack_fd as u32,
            self.cmd_fd as u32,
            ack_byte_addr,
            frame_addr,
            stub_addr,
        );
        if trampoline.len() > 512 {
            return Err(ProductionError::Refused(String::from(
                "restorer trampoline exceeds its blob slot",
            )));
        }
        // SAFETY: scratch is the two pages just mapped RW
        // above; frame/fpstate/ack byte fit page 0 (checked
        // lengths), trampoline+stub fit page 1. No restored
        // VMA overlaps (checked), and nothing else aliases
        // these fresh anonymous pages.
        unsafe {
            core::ptr::copy_nonoverlapping(frame.as_ptr(), frame_addr as *mut u8, frame.len());
            core::ptr::copy_nonoverlapping(
                fpstate.as_ptr(),
                fpstate_addr as *mut u8,
                fpstate.len(),
            );
            core::ptr::write(ack_byte_addr as *mut u8, 0);
            core::ptr::copy_nonoverlapping(
                trampoline.as_ptr(),
                trampoline_addr as *mut u8,
                trampoline.len(),
            );
            core::ptr::copy_nonoverlapping(
                RESTORER_STUB.as_ptr(),
                stub_addr as *mut u8,
                RESTORER_STUB.len(),
            );
            // After the stub: exit_group(127) if sigreturn
            // ever returns instead of resuming.
            let tail: [u8; 12] = [
                0xb8, 231, 0, 0, 0, // mov eax, 231
                0xbf, 127, 0, 0, 0, // mov edi, 127
                0x0f, 0x05, // syscall
            ];
            core::ptr::copy_nonoverlapping(
                tail.as_ptr(),
                (stub_addr as usize + RESTORER_STUB.len()) as *mut u8,
                tail.len(),
            );
        }
        check(
            "protect restorer trampoline",
            syscall(
                SYS_MPROTECT,
                trampoline_addr as i64,
                4096,
                PROT_READ | PROT_EXEC,
                0,
                0,
                0,
            ),
        )?;
        self.close_unrestored_fds();
        // Jump to the trampoline. It sets FS/GS, acks,
        // closes control fds, switches rsp to the frame and
        // sigreturns; it never returns here.
        // SAFETY: trampoline_addr holds the trampoline bytes
        // just written and protected RX; the trampoline is
        // position-independent, touches only its immediates
        // and the ack byte, and exits the process on any
        // failure path.
        unsafe {
            core::arch::asm!(
                "call rax",
                in("rax") trampoline_addr,
                options(noreturn),
            );
        }
    }

    /// Close every fd >= 3 except restored sockets and the
    /// control pair (the trampoline closes those), so the
    /// resumed task's fd table is exactly the image's.
    fn close_unrestored_fds(&self) {
        let mut keep: Vec<u32> = self.plan.sockets.sockets.iter().map(|s| s.fd).collect();
        keep.push(self.cmd_fd as u32);
        keep.push(self.ack_fd as u32);
        keep.sort_unstable();
        keep.dedup();
        let mut next = 3u32;
        for fd in keep {
            if fd > next {
                let _ = syscall(
                    SYS_CLOSE_RANGE,
                    i64::from(next),
                    i64::from(fd - 1),
                    0,
                    0,
                    0,
                    0,
                );
            }
            next = next.max(fd + 1);
        }
        let _ = syscall(
            SYS_CLOSE_RANGE,
            i64::from(next),
            i64::from(u32::MAX),
            0,
            0,
            0,
            0,
        );
    }
}
