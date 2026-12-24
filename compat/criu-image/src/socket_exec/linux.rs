// SPDX-License-Identifier: MIT OR Apache-2.0
//! Linux-ABI binding for [`super::SocketOs`]: raw x86_64
//! syscalls, no libc. The restorer is a Linux-ABI process
//! (on NARF after kexec, or on a Linux host for fixtures),
//! and this crate is `no_std`, so the binding is inline asm
//! over the stable syscall numbers. Every number/flag below
//! is the x86_64 Linux ABI; nothing is guessed.

use alloc::vec::Vec;
use core::fmt;

use super::SocketOs;
use crate::sockets::{AF_INET, AF_INET6, AF_UNIX, SOCK_CLOEXEC};

// Syscall numbers (x86_64).
const SYS_CLOSE: i64 = 3;
const SYS_FCNTL: i64 = 72;
const SYS_SOCKET: i64 = 41;
const SYS_SHUTDOWN: i64 = 48;
const SYS_BIND: i64 = 49;
const SYS_LISTEN: i64 = 50;
const SYS_GETSOCKNAME: i64 = 51;
const SYS_SETSOCKOPT: i64 = 54;
const SYS_UNLINK: i64 = 87;
const SYS_DUP3: i64 = 292;

const F_GETFD: i64 = 1;
const O_CLOEXEC: i64 = 0o2_000_000;
const IPPROTO_IPV6: i64 = 41;
const IPV6_V6ONLY: i64 = 26;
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

/// `sockaddr_in`/`sockaddr_in6` bytes for a recorded bind:
/// family little-endian, port big-endian, address bytes are
/// each recorded word's little-endian bytes (the image word
/// for 127.0.0.1 is `0x0100_007f`). An empty address is the
/// wildcard. Returns (bytes, length).
fn inet_sockaddr(family: u32, addr: &[u32], port: u32) -> Result<([u8; 28], usize), LinuxError> {
    let mut buf = [0u8; 28];
    buf[0..2].copy_from_slice(&(family as u16).to_le_bytes());
    buf[2..4].copy_from_slice(&(port as u16).to_be_bytes());
    match family {
        AF_INET => {
            if addr.len() > 1 {
                return Err(LinuxError(EINVAL));
            }
            if let Some(word) = addr.first() {
                buf[4..8].copy_from_slice(&word.to_le_bytes());
            }
            Ok((buf, 16))
        }
        AF_INET6 => {
            if addr.len() > 4 {
                return Err(LinuxError(EINVAL));
            }
            for (i, word) in addr.iter().enumerate() {
                buf[8 + i * 4..12 + i * 4].copy_from_slice(&word.to_le_bytes());
            }
            Ok((buf, 28))
        }
        _ => Err(LinuxError(EINVAL)),
    }
}

/// The Linux-ABI [`SocketOs`]. Stateless: sockets are placed
/// at exactly the recorded fd numbers.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxSocketOs;

impl LinuxSocketOs {
    /// Move a just-created fd onto `want`, refusing if `want`
    /// is already occupied (a restored socket must never
    /// clobber a stdio or unrelated fd). `cloexec` preserves
    /// the recorded `SOCK_CLOEXEC` across the move.
    fn place(&mut self, fd: i64, want: u32, cloexec: bool) -> Result<(), LinuxError> {
        if fd == i64::from(want) {
            return Ok(());
        }
        let occupied = syscall(SYS_FCNTL, i64::from(want), F_GETFD, 0, 0, 0, 0);
        if occupied >= 0 {
            self.close(fd as u32);
            return Err(LinuxError(EEXIST));
        }
        let flags = if cloexec { O_CLOEXEC } else { 0 };
        let ret = syscall(SYS_DUP3, fd, i64::from(want), flags, 0, 0, 0);
        self.close(fd as u32);
        check(ret).map(|_| ())
    }
}

impl SocketOs for LinuxSocketOs {
    type Error = LinuxError;

    fn create(
        &mut self,
        family: u32,
        sock_type: u32,
        proto: u32,
        want_fd: u32,
    ) -> Result<(), LinuxError> {
        let fd = check(syscall(
            SYS_SOCKET,
            i64::from(family),
            i64::from(sock_type),
            i64::from(proto),
            0,
            0,
            0,
        ))?;
        self.place(fd, want_fd, sock_type & SOCK_CLOEXEC != 0)
    }

    fn set_v6only(&mut self, fd: u32, on: bool) -> Result<(), LinuxError> {
        let value: i32 = i32::from(on);
        check(syscall(
            SYS_SETSOCKOPT,
            i64::from(fd),
            IPPROTO_IPV6,
            IPV6_V6ONLY,
            &value as *const i32 as i64,
            4,
            0,
        ))
        .map(|_| ())
    }

    fn bind_inet(
        &mut self,
        fd: u32,
        family: u32,
        addr: &[u32],
        port: u32,
    ) -> Result<(), LinuxError> {
        let (buf, len) = inet_sockaddr(family, addr, port)?;
        check(syscall(
            SYS_BIND,
            i64::from(fd),
            buf.as_ptr() as i64,
            len as i64,
            0,
            0,
            0,
        ))
        .map(|_| ())
    }

    fn bind_unix(&mut self, fd: u32, name: &[u8]) -> Result<(), LinuxError> {
        if name.is_empty() || name.len() > 108 {
            return Err(LinuxError(EINVAL));
        }
        // sockaddr_un: family u16 + sun_path[108]. Abstract
        // names (leading NUL) take exactly their bytes; a
        // pathname takes its bytes plus the NUL terminator.
        let mut buf = [0u8; 110];
        buf[0..2].copy_from_slice(&(AF_UNIX as u16).to_le_bytes());
        buf[2..2 + name.len()].copy_from_slice(name);
        let len = if name[0] == 0 {
            2 + name.len()
        } else {
            if name.len() > 107 {
                return Err(LinuxError(EINVAL));
            }
            2 + name.len() + 1
        };
        check(syscall(
            SYS_BIND,
            i64::from(fd),
            buf.as_ptr() as i64,
            len as i64,
            0,
            0,
            0,
        ))
        .map(|_| ())
    }

    fn listen(&mut self, fd: u32, backlog: u32) -> Result<(), LinuxError> {
        check(syscall(
            SYS_LISTEN,
            i64::from(fd),
            i64::from(backlog),
            0,
            0,
            0,
            0,
        ))
        .map(|_| ())
    }

    fn shutdown(&mut self, fd: u32, mask: u32) -> Result<(), LinuxError> {
        // sk_shutdown mask -> shutdown(2) how: READ(1)->SHUT_RD(0),
        // WRITE(2)->SHUT_WR(1), BOTH(3)->SHUT_RDWR(2).
        let how = match mask {
            1 => 0,
            2 => 1,
            3 => 2,
            _ => return Err(LinuxError(EINVAL)),
        };
        check(syscall(SYS_SHUTDOWN, i64::from(fd), how, 0, 0, 0, 0)).map(|_| ())
    }

    fn sockname_inet(&mut self, fd: u32) -> Result<(u32, Vec<u32>, u32), LinuxError> {
        let mut buf = [0u8; 28];
        let mut len: u32 = buf.len() as u32;
        check(syscall(
            SYS_GETSOCKNAME,
            i64::from(fd),
            buf.as_mut_ptr() as i64,
            &mut len as *mut u32 as i64,
            0,
            0,
            0,
        ))?;
        let family = u32::from(u16::from_le_bytes(buf[0..2].try_into().unwrap()));
        let port = u32::from(u16::from_be_bytes(buf[2..4].try_into().unwrap()));
        let words = match family {
            AF_INET => alloc::vec![u32::from_le_bytes(buf[4..8].try_into().unwrap())],
            AF_INET6 => (0..4)
                .map(|i| u32::from_le_bytes(buf[8 + i * 4..12 + i * 4].try_into().unwrap()))
                .collect(),
            _ => return Err(LinuxError(EINVAL)),
        };
        Ok((family, words, port))
    }

    fn sockname_unix(&mut self, fd: u32) -> Result<Vec<u8>, LinuxError> {
        let mut buf = [0u8; 110];
        let mut len: u32 = buf.len() as u32;
        check(syscall(
            SYS_GETSOCKNAME,
            i64::from(fd),
            buf.as_mut_ptr() as i64,
            &mut len as *mut u32 as i64,
            0,
            0,
            0,
        ))?;
        let family = u32::from(u16::from_le_bytes(buf[0..2].try_into().unwrap()));
        if family != AF_UNIX {
            return Err(LinuxError(EINVAL));
        }
        let len = (len as usize).min(buf.len());
        if len <= 2 {
            return Ok(Vec::new());
        }
        let mut name = buf[2..len].to_vec();
        // Pathnames come back NUL-terminated; abstract names
        // (leading NUL) are exact bytes.
        if name[0] != 0 && name.last() == Some(&0) {
            name.pop();
        }
        Ok(name)
    }

    fn unlink_path(&mut self, path: &[u8]) {
        if path.contains(&0) {
            return;
        }
        let mut cpath: Vec<u8> = Vec::with_capacity(path.len() + 1);
        cpath.extend_from_slice(path);
        cpath.push(0);
        let _ = syscall(SYS_UNLINK, cpath.as_ptr() as i64, 0, 0, 0, 0, 0);
    }

    fn close(&mut self, fd: u32) {
        let _ = syscall(SYS_CLOSE, i64::from(fd), 0, 0, 0, 0, 0);
    }
}
