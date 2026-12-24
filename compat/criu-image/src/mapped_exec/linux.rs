// SPDX-License-Identifier: MIT OR Apache-2.0
//! Linux-ABI binding for [`super::MappedFileOs`]: raw x86_64
//! syscalls, no libc. The restorer is a Linux-ABI process
//! (on NARF after kexec, or on a Linux host for fixtures),
//! and this crate is `no_std`, so the binding is inline asm
//! over the stable syscall numbers. Every number/flag below
//! is the x86_64 Linux ABI; nothing is guessed.

use alloc::vec::Vec;
use core::fmt;

use super::{MappedFileOs, OpenFileIdentity};

// Syscall numbers (x86_64).
const SYS_CLOSE: i64 = 3;
const SYS_FSTAT: i64 = 5;
const SYS_MMAP: i64 = 9;
const SYS_MPROTECT: i64 = 10;
const SYS_MUNMAP: i64 = 11;
const SYS_PWRITE64: i64 = 18;
const SYS_PREAD64: i64 = 17;
const SYS_MSYNC: i64 = 26;
const SYS_FCNTL: i64 = 72;
const SYS_FTRUNCATE: i64 = 77;
const SYS_FCHMOD: i64 = 91;
const SYS_OPENAT: i64 = 257;
const SYS_DUP3: i64 = 292;
const SYS_MEMFD_CREATE: i64 = 319;

const AT_FDCWD: i64 = -100;
const O_RDONLY: i64 = 0;
const O_RDWR: i64 = 0o2;
const O_CLOEXEC: i64 = 0o2_000_000;
const F_GETFD: i64 = 1;
const MFD_CLOEXEC: i64 = 0x0001;
const MAP_SHARED: i64 = 0x01;
const MAP_PRIVATE: i64 = 0x02;
const MAP_ANONYMOUS: i64 = 0x20;
const MAP_FIXED_NOREPLACE: i64 = 0x10_0000;
const MS_SYNC: i64 = 0x4;
const EINVAL: i32 = 22;
const EEXIST: i32 = 17;

/// A failed Linux syscall, by errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinuxError(pub i32);

impl fmt::Display for LinuxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "errno {}", self.0)
    }
}

fn check(ret: i64) -> Result<i64, LinuxError> {
    if (-4095..0).contains(&ret) {
        Err(LinuxError((-ret) as i32))
    } else {
        Ok(ret)
    }
}

/// Raw syscall, up to six arguments. The kernel clobbers
/// `rcx`/`r11`; all other registers are preserved by the ABI.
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

/// The Linux-ABI [`MappedFileOs`]. Stateless: temp fds are
/// placed at exactly the planner-allocated numbers.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxMappedFileOs;

impl LinuxMappedFileOs {
    /// Move a just-created fd onto `want`, refusing if `want`
    /// is already occupied (a temp fd must never clobber a
    /// restored or unrelated fd).
    fn place(&mut self, fd: i64, want: u32) -> Result<(), LinuxError> {
        if fd == i64::from(want) {
            return Ok(());
        }
        let occupied = syscall(SYS_FCNTL, i64::from(want), F_GETFD, 0, 0, 0, 0);
        if occupied >= 0 {
            self.close(fd as u32);
            return Err(LinuxError(EEXIST));
        }
        let ret = syscall(SYS_DUP3, fd, i64::from(want), O_CLOEXEC, 0, 0, 0);
        self.close(fd as u32);
        check(ret).map(|_| ())
    }
}

impl MappedFileOs for LinuxMappedFileOs {
    type Error = LinuxError;

    fn open_mapped(&mut self, path: &str, write: bool, want_fd: u32) -> Result<(), LinuxError> {
        if path.as_bytes().contains(&0) {
            return Err(LinuxError(EINVAL));
        }
        let mut cpath: Vec<u8> = Vec::with_capacity(path.len() + 1);
        cpath.extend_from_slice(path.as_bytes());
        cpath.push(0);
        let flags = (if write { O_RDWR } else { O_RDONLY }) | O_CLOEXEC;
        let fd = check(syscall(
            SYS_OPENAT,
            AT_FDCWD,
            cpath.as_ptr() as i64,
            flags,
            0,
            0,
            0,
        ))?;
        self.place(fd, want_fd)
    }

    fn create_unlinked(&mut self, mode: u32, want_fd: u32) -> Result<(), LinuxError> {
        // memfd: an unlinked regular file with no pathname at
        // all, so a ghost can never be reached (or confused
        // with a new file) through its recorded path.
        let name = b"narf-criu-ghost\0";
        let fd = check(syscall(
            SYS_MEMFD_CREATE,
            name.as_ptr() as i64,
            MFD_CLOEXEC,
            0,
            0,
            0,
            0,
        ))?;
        let ret = syscall(SYS_FCHMOD, fd, i64::from(mode & 0o777), 0, 0, 0, 0);
        if let Err(e) = check(ret) {
            self.close(fd as u32);
            return Err(e);
        }
        self.place(fd, want_fd)
    }

    fn truncate(&mut self, fd: u32, len: u64) -> Result<(), LinuxError> {
        check(syscall(
            SYS_FTRUNCATE,
            i64::from(fd),
            len as i64,
            0,
            0,
            0,
            0,
        ))
        .map(|_| ())
    }

    fn write_all_at(&mut self, fd: u32, offset: u64, bytes: &[u8]) -> Result<(), LinuxError> {
        let mut done = 0usize;
        while done < bytes.len() {
            let n = check(syscall(
                SYS_PWRITE64,
                i64::from(fd),
                bytes[done..].as_ptr() as i64,
                (bytes.len() - done) as i64,
                (offset + done as u64) as i64,
                0,
                0,
            ))?;
            if n == 0 {
                return Err(LinuxError(28)); // ENOSPC: short write
            }
            done += n as usize;
        }
        Ok(())
    }

    fn read_at(&mut self, fd: u32, offset: u64, buf: &mut [u8]) -> Result<usize, LinuxError> {
        let n = check(syscall(
            SYS_PREAD64,
            i64::from(fd),
            buf.as_mut_ptr() as i64,
            buf.len() as i64,
            offset as i64,
            0,
            0,
        ))?;
        Ok(n as usize)
    }

    fn identity(&mut self, fd: u32) -> Result<OpenFileIdentity, LinuxError> {
        // x86_64 `struct stat` is 144 bytes: st_dev@0,
        // st_ino@8, st_mode@24 (u32), st_size@48 (i64).
        let mut buf = [0u8; 144];
        check(syscall(
            SYS_FSTAT,
            i64::from(fd),
            buf.as_mut_ptr() as i64,
            0,
            0,
            0,
            0,
        ))?;
        let u64_at = |at: usize| u64::from_le_bytes(buf[at..at + 8].try_into().unwrap());
        Ok(OpenFileIdentity {
            size: u64_at(48),
            mode: u32::from_le_bytes(buf[24..28].try_into().unwrap()),
            ino: u64_at(8),
            dev: u64_at(0),
        })
    }

    fn map_fixed(
        &mut self,
        addr: u64,
        len: u64,
        prot: u32,
        shared: bool,
        flags: u32,
        fd: Option<u32>,
        offset: u64,
    ) -> Result<(), LinuxError> {
        // Honour the recorded bits that change mapping
        // semantics; legacy DENYWRITE/EXECUTABLE and
        // POPULATE/NONBLOCK are dropped (population here is
        // explicit, and the kernel ignores the legacy pair).
        const HONOUR: u32 = 0x100 // MAP_GROWSDOWN
            | 0x2000 // MAP_LOCKED
            | 0x4000 // MAP_NORESERVE
            | 0x2_0000; // MAP_STACK
        let mut map_flags = MAP_FIXED_NOREPLACE
            | if shared { MAP_SHARED } else { MAP_PRIVATE }
            | i64::from(flags & HONOUR);
        if fd.is_none() {
            map_flags |= MAP_ANONYMOUS;
        }
        let ret = check(syscall(
            SYS_MMAP,
            addr as i64,
            len as i64,
            i64::from(prot),
            map_flags,
            fd.map_or(-1, i64::from),
            offset as i64,
        ))?;
        if ret as u64 != addr {
            // FIXED_NOREPLACE either maps exactly there or
            // fails; anything else is a kernel ABI surprise.
            let _ = syscall(SYS_MUNMAP, ret, len as i64, 0, 0, 0, 0);
            return Err(LinuxError(EINVAL));
        }
        Ok(())
    }

    fn protect(&mut self, addr: u64, len: u64, prot: u32) -> Result<(), LinuxError> {
        check(syscall(
            SYS_MPROTECT,
            addr as i64,
            len as i64,
            i64::from(prot),
            0,
            0,
            0,
        ))
        .map(|_| ())
    }

    fn copy_in(&mut self, addr: u64, bytes: &[u8]) -> Result<(), LinuxError> {
        // SAFETY: the executor calls this only for a run
        // inside a VMA it just mapped writable (map prot
        // gained PROT_WRITE wherever a run lands), with the
        // run bounds revalidated against the VMA and the
        // pages image before any OS call.
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), addr as *mut u8, bytes.len());
        }
        Ok(())
    }

    fn sync_shared(&mut self, addr: u64, len: u64) -> Result<(), LinuxError> {
        check(syscall(
            SYS_MSYNC,
            addr as i64,
            len as i64,
            MS_SYNC,
            0,
            0,
            0,
        ))
        .map(|_| ())
    }

    fn unmap(&mut self, addr: u64, len: u64) {
        let _ = syscall(SYS_MUNMAP, addr as i64, len as i64, 0, 0, 0, 0);
    }

    fn close(&mut self, fd: u32) {
        let _ = syscall(SYS_CLOSE, i64::from(fd), 0, 0, 0, 0, 0);
    }
}
