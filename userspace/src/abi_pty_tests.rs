// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — the pty surface `openpty(3)` +
//! `ttyname(3)` drive.
//!
//! OpenSSH's `pty_allocate` is `openpty()` then `ttyname(slave)`, and it
//! dies with "openpty returns device for which ttyname fails" when the
//! second fails. These cases issue the exact syscalls glibc makes:
//!
//! * `openpty`: `open("/dev/ptmx")`, `TIOCGPTN`, `TIOCSPTLCK(0)`, then
//!   `ioctl(master, TIOCGPTPEER, O_RDWR|O_NOCTTY)` — the slave is never
//!   opened by path.
//! * `ttyname` (sysdeps/unix/sysv/linux/ttyname.c): `TCGETS`, `fstat`,
//!   `readlink("/proc/self/fd/N")`, `stat` of the link target, which must be
//!   a character device with the fstat's `st_ino`/`st_dev`/`st_rdev`; failing
//!   that, a `getdents64` scan of `/dev/pts` for an entry whose `d_ino` is the
//!   fstat's `st_ino`.

use crate::abi_test_support::*;

const O_RDWR: u64 = 0o2;
const O_NOCTTY: u64 = 0o400;
const O_DIRECTORY: u64 = 0o200000;
const TCGETS: u64 = 0x5401;
const TIOCGPTN: u64 = 0x8004_5430;
const TIOCSPTLCK: u64 = 0x4004_5431;
const TIOCGPTPEER: u64 = 0x5441;
const S_IFMT: u32 = 0o170000;
const S_IFCHR: u32 = 0o020000;

/// `(st_dev, st_ino, st_rdev, st_mode)` out of a raw `struct stat`.
fn stat_ids(sb: &[u8]) -> (u64, u64, u64, u32) {
    (
        u64::from_ne_bytes(sb[0..8].try_into().unwrap()),
        u64::from_ne_bytes(sb[8..16].try_into().unwrap()),
        stat_rdev(sb),
        stat_mode(sb),
    )
}

fn close(fd: u64) {
    let _ = call(Syscall::Close.raw(), a0(fd));
}

/// glibc `posix_openpt` + `grantpt` (a no-op on devpts) + `unlockpt` +
/// `ptsname_r`: the master fd and the pts index.
fn open_master() -> Result<(u64, u32), &'static str> {
    let master = match call_open(c"/dev/ptmx".as_ptr() as u64, O_RDWR | O_NOCTTY) {
        Some(fd) if fd >= 0 => fd as u64,
        _ => return Err("open(/dev/ptmx) failed"),
    };
    let mut index: u32 = u32::MAX;
    if call(
        Syscall::Ioctl.raw(),
        a2(master, TIOCGPTN, &mut index as *mut u32 as u64),
    ) != Some(0)
    {
        close(master);
        return Err("TIOCGPTN failed on a fresh master");
    }
    let mut unlock: i32 = 0;
    if call(
        Syscall::Ioctl.raw(),
        a2(master, TIOCSPTLCK, &mut unlock as *mut i32 as u64),
    ) != Some(0)
    {
        close(master);
        return Err("TIOCSPTLCK(0) failed on a fresh master");
    }
    Ok((master, index))
}

/// glibc `ttyname(fd)`'s first, `/proc/self/fd` branch. `Ok(name)` is what
/// `ttyname` would return; an `Err` names the step that sent glibc to its
/// directory-scan fallback.
fn ttyname_via_proc(fd: u64) -> Result<alloc::string::String, &'static str> {
    let mut termios = [0u8; 64];
    if call(
        Syscall::Ioctl.raw(),
        a2(fd, TCGETS, termios.as_mut_ptr() as u64),
    ) != Some(0)
    {
        return Err("tcgetattr(TCGETS) failed on the pty slave");
    }
    let mut fsb = [0u8; 256];
    if call(Syscall::Fstat.raw(), a1(fd, fsb.as_mut_ptr() as u64)) != Some(0) {
        return Err("fstat failed on the pty slave");
    }
    let (fdev, fino, frdev, fmode) = stat_ids(&fsb);
    if fmode & S_IFMT != S_IFCHR {
        return Err("fstat of the pty slave is not S_IFCHR");
    }
    let link = alloc::format!("/proc/self/fd/{fd}\0");
    let mut target = [0u8; 128];
    let len = match call_readlink(link.as_ptr() as u64, target.as_mut_ptr() as u64, 127) {
        Some(n) if n > 0 => n as usize,
        _ => return Err("readlink(/proc/self/fd/N) failed for the pty slave"),
    };
    if target[0] != b'/' {
        return Err("readlink(/proc/self/fd/N) of the pty slave is not an absolute path");
    }
    // `target` is NUL-terminated: 127 of 128 bytes were offered.
    let mut tsb = [0u8; 256];
    if call_stat(target.as_ptr() as u64, tsb.as_mut_ptr() as u64) != Some(0) {
        return Err("stat of the /proc/self/fd/N target failed");
    }
    let (tdev, tino, trdev, tmode) = stat_ids(&tsb);
    if tmode & S_IFMT != S_IFCHR {
        return Err("the /proc/self/fd/N target is not a character device");
    }
    if tino != fino {
        return Err("st_ino of the link target differs from fstat of the slave");
    }
    if tdev != fdev {
        return Err("st_dev of the link target differs from fstat of the slave");
    }
    if trdev != frdev {
        return Err("st_rdev of the link target differs from fstat of the slave");
    }
    core::str::from_utf8(&target[..len])
        .map(alloc::string::String::from)
        .map_err(|_| "the /proc/self/fd/N target is not UTF-8")
}

/// `openpty` hands sshd a slave made by `TIOCGPTPEER`; `ttyname` of it is
/// `/dev/pts/<N>` through the `/proc/self/fd` link, exactly as
/// `ptm_open_peer`'s `dentry_open` of the devpts dentry yields on Linux.
fn smoke_abi_pty_ttyname_of_tiocgptpeer_slave() -> TestResult {
    with_setup(|| {
        let prev = narf_filesystem::procfs::__test_fd_path_hook_snapshot();
        narf_filesystem::procfs::__test_fd_path_hook_restore(crate::handlers::fd_path_of as usize);
        let outcome = (|| {
            let (master, index) = open_master()?;
            let slave = match call(
                Syscall::Ioctl.raw(),
                a2(master, TIOCGPTPEER, O_RDWR | O_NOCTTY),
            ) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => {
                    close(master);
                    return Err("TIOCGPTPEER did not return a slave fd");
                }
            };
            let name = ttyname_via_proc(slave);
            close(slave);
            close(master);
            if name? != alloc::format!("/dev/pts/{index}") {
                return Err("ttyname of the TIOCGPTPEER slave is not /dev/pts/<TIOCGPTN>");
            }
            Ok(())
        })();
        narf_filesystem::procfs::__test_fd_path_hook_restore(prev);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_ttyname_of_tiocgptpeer_slave
);

/// The pre-`TIOCGPTPEER` `openpty`: `ptsname_r` then `open("/dev/pts/N")`.
fn smoke_abi_pty_ttyname_of_path_opened_slave() -> TestResult {
    with_setup(|| {
        let prev = narf_filesystem::procfs::__test_fd_path_hook_snapshot();
        narf_filesystem::procfs::__test_fd_path_hook_restore(crate::handlers::fd_path_of as usize);
        let outcome = (|| {
            let (master, index) = open_master()?;
            let path = alloc::format!("/dev/pts/{index}\0");
            let slave = match call_open(path.as_ptr() as u64, O_RDWR | O_NOCTTY) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => {
                    close(master);
                    return Err("open(/dev/pts/N) failed after unlockpt");
                }
            };
            let name = ttyname_via_proc(slave);
            close(slave);
            close(master);
            if name? != alloc::format!("/dev/pts/{index}") {
                return Err("ttyname of the path-opened slave is not /dev/pts/<TIOCGPTN>");
            }
            Ok(())
        })();
        narf_filesystem::procfs::__test_fd_path_hook_restore(prev);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_ttyname_of_path_opened_slave
);

/// Send `fd` over a fresh AF_UNIX socketpair with SCM_RIGHTS and return the
/// descriptor `recvmsg` installed — how sshd's monitor hands the pty it
/// allocated to the session process (`mm_send_fd` / `mm_receive_fd`).
fn pass_fd(fd: u64) -> Result<u64, &'static str> {
    const AF_UNIX: u64 = 1;
    const SOCK_STREAM: u64 = 1;
    const SOL_SOCKET: i32 = 1;
    const SCM_RIGHTS: i32 = 1;
    let mut sv = [0u8; 8];
    if call(
        Syscall::SocketPair.raw(),
        a3(AF_UNIX, SOCK_STREAM, 0, sv.as_mut_ptr() as u64),
    ) != Some(0)
    {
        return Err("socketpair failed");
    }
    let tx = i32::from_ne_bytes([sv[0], sv[1], sv[2], sv[3]]) as u64;
    let rx = i32::from_ne_bytes([sv[4], sv[5], sv[6], sv[7]]) as u64;
    let outcome = (|| {
        let payload = [0u8; 1];
        let mut iov = [0u8; 16];
        iov[0..8].copy_from_slice(&(payload.as_ptr() as u64).to_ne_bytes());
        iov[8..16].copy_from_slice(&1u64.to_ne_bytes());
        // cmsghdr (16) + one int, padded to 8.
        let mut ctrl = [0u8; 24];
        ctrl[0..8].copy_from_slice(&20u64.to_ne_bytes());
        ctrl[8..12].copy_from_slice(&SOL_SOCKET.to_ne_bytes());
        ctrl[12..16].copy_from_slice(&SCM_RIGHTS.to_ne_bytes());
        ctrl[16..20].copy_from_slice(&(fd as i32).to_ne_bytes());
        let mut smsg = [0u8; 56];
        smsg[16..24].copy_from_slice(&(iov.as_ptr() as u64).to_ne_bytes());
        smsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        smsg[32..40].copy_from_slice(&(ctrl.as_ptr() as u64).to_ne_bytes());
        smsg[40..48].copy_from_slice(&24u64.to_ne_bytes());
        if call(
            Syscall::SocketSendMsg.raw(),
            a2(tx, smsg.as_ptr() as u64, 0),
        ) != Some(1)
        {
            return Err("sendmsg(SCM_RIGHTS) failed");
        }
        let mut byte = [0u8; 1];
        let mut riov = [0u8; 16];
        riov[0..8].copy_from_slice(&(byte.as_mut_ptr() as u64).to_ne_bytes());
        riov[8..16].copy_from_slice(&1u64.to_ne_bytes());
        let mut rctrl = [0u8; 64];
        let mut rmsg = [0u8; 56];
        rmsg[16..24].copy_from_slice(&(riov.as_ptr() as u64).to_ne_bytes());
        rmsg[24..32].copy_from_slice(&1u64.to_ne_bytes());
        rmsg[32..40].copy_from_slice(&(rctrl.as_mut_ptr() as u64).to_ne_bytes());
        rmsg[40..48].copy_from_slice(&64u64.to_ne_bytes());
        if call(
            Syscall::SocketRecvMsg.raw(),
            a2(rx, rmsg.as_mut_ptr() as u64, 0),
        ) != Some(1)
        {
            return Err("recvmsg of the SCM_RIGHTS message failed");
        }
        let ctrllen = u64::from_ne_bytes(rmsg[40..48].try_into().unwrap());
        let level = i32::from_ne_bytes(rctrl[8..12].try_into().unwrap());
        let ctype = i32::from_ne_bytes(rctrl[12..16].try_into().unwrap());
        let received = i32::from_ne_bytes(rctrl[16..20].try_into().unwrap());
        if ctrllen < 20 || level != SOL_SOCKET || ctype != SCM_RIGHTS || received < 0 {
            return Err("recvmsg did not install the passed descriptor");
        }
        Ok(received as u64)
    })();
    close(tx);
    close(rx);
    outcome
}

/// A descriptor received over SCM_RIGHTS is the sender's open file
/// (`scm_fp_dup` / `receive_fd`), so `/proc/self/fd/N` names the same path:
/// the pty sshd's monitor allocated is still `/dev/pts/<N>` to `ttyname` in
/// the session process that receives it and makes it stdin.
fn smoke_abi_pty_ttyname_of_scm_rights_slave() -> TestResult {
    with_setup(|| {
        let prev = narf_filesystem::procfs::__test_fd_path_hook_snapshot();
        narf_filesystem::procfs::__test_fd_path_hook_restore(crate::handlers::fd_path_of as usize);
        let outcome = (|| {
            let (master, index) = open_master()?;
            let path = alloc::format!("/dev/pts/{index}\0");
            let slave = match call_open(path.as_ptr() as u64, O_RDWR | O_NOCTTY) {
                Some(fd) if fd >= 0 => fd as u64,
                _ => {
                    close(master);
                    return Err("open(/dev/pts/N) failed after unlockpt");
                }
            };
            let received = pass_fd(slave);
            let name = received.and_then(ttyname_via_proc);
            if let Ok(fd) = received {
                close(fd);
            }
            close(slave);
            close(master);
            if name? != alloc::format!("/dev/pts/{index}") {
                return Err("ttyname of the received slave is not /dev/pts/<TIOCGPTN>");
            }
            Ok(())
        })();
        narf_filesystem::procfs::__test_fd_path_hook_restore(prev);
        outcome
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_ttyname_of_scm_rights_slave);

/// glibc `ttyname`'s fallback (`getttyname("/dev/pts", ...)`): the `/dev/pts`
/// entry named `<N>` carries the `d_ino` that `fstat` of the slave reports.
fn smoke_abi_pty_devpts_dirent_ino_matches_fstat() -> TestResult {
    with_setup(|| {
        let (master, index) = open_master()?;
        let slave = match call(
            Syscall::Ioctl.raw(),
            a2(master, TIOCGPTPEER, O_RDWR | O_NOCTTY),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => {
                close(master);
                return Err("TIOCGPTPEER did not return a slave fd");
            }
        };
        let mut fsb = [0u8; 256];
        let frc = call(Syscall::Fstat.raw(), a1(slave, fsb.as_mut_ptr() as u64));
        let (_, fino, _, _) = stat_ids(&fsb);
        let dir = call_open(c"/dev/pts".as_ptr() as u64, O_DIRECTORY);
        let want = alloc::format!("{index}");
        let mut found: Option<u64> = None;
        if let Some(dirfd) = dir.filter(|fd| *fd >= 0) {
            let mut buf = [0u8; 1024];
            loop {
                let n = match call(
                    Syscall::Getdents64.raw(),
                    a2(dirfd as u64, buf.as_mut_ptr() as u64, buf.len() as u64),
                ) {
                    Some(n) if n > 0 => n as usize,
                    _ => break,
                };
                let mut off = 0usize;
                while off + 19 <= n {
                    let ino = u64::from_ne_bytes(buf[off..off + 8].try_into().unwrap());
                    let reclen =
                        u16::from_ne_bytes(buf[off + 16..off + 18].try_into().unwrap()) as usize;
                    if reclen == 0 || off + reclen > n {
                        break;
                    }
                    let name = &buf[off + 19..off + reclen];
                    let name = &name[..name.iter().position(|b| *b == 0).unwrap_or(name.len())];
                    if name == want.as_bytes() {
                        found = Some(ino);
                    }
                    off += reclen;
                }
            }
            close(dirfd as u64);
        }
        close(slave);
        close(master);
        if frc != Some(0) {
            return Err("fstat failed on the pty slave");
        }
        if !matches!(dir, Some(fd) if fd >= 0) {
            return Err("open(/dev/pts, O_DIRECTORY) failed");
        }
        match found {
            None => Err("getdents64(/dev/pts) has no entry for the live pty"),
            Some(ino) if ino != fino => {
                Err("d_ino of /dev/pts/<N> differs from fstat st_ino of the slave")
            }
            Some(_) => Ok(()),
        }
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_devpts_dirent_ino_matches_fstat
);

/// `TCSETSF2` (`tcsetattr(..., TCSAFLUSH, ...)` in glibc) must discard queued
/// input on both slave and master endpoints, matching `TCSETSF`.
fn smoke_abi_pty_tcsetsf2_flushes_queued_input() -> TestResult {
    const O_NONBLOCK: u64 = 0o4000;
    const TCGETS2: u64 = 0x802c_542a;
    const TCSETSF2: u64 = 0x402c_542d;
    const EAGAIN: i64 = -11;

    with_setup(|| {
        let (master, _index) = open_master()?;
        let slave = match call(
            Syscall::Ioctl.raw(),
            a2(master, TIOCGPTPEER, O_RDWR | O_NOCTTY | O_NONBLOCK),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => {
                close(master);
                return Err("TIOCGPTPEER failed");
            }
        };

        let mut t2 = [0u8; 44];
        if call(
            Syscall::Ioctl.raw(),
            a2(slave, TCGETS2, t2.as_mut_ptr() as u64),
        ) != Some(0)
        {
            close(slave);
            close(master);
            return Err("TCGETS2 on slave failed");
        }

        // Case 1: queued input flushed by TCSETSF2 on the slave fd.
        if call(
            Syscall::Write.raw(),
            a2(master, b"stale\n".as_ptr() as u64, 6),
        ) != Some(6)
        {
            close(slave);
            close(master);
            return Err("master write failed");
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(slave, TCSETSF2, t2.as_ptr() as u64),
        ) != Some(0)
        {
            close(slave);
            close(master);
            return Err("TCSETSF2 on slave failed");
        }
        let mut rbuf = [0u8; 16];
        if call(
            Syscall::Read.raw(),
            a2(slave, rbuf.as_mut_ptr() as u64, rbuf.len() as u64),
        ) != Some(EAGAIN)
        {
            close(slave);
            close(master);
            return Err("TCSETSF2 on slave did not discard queued input");
        }

        // Case 2: queued input flushed by TCSETSF2 on the master fd.
        if call(
            Syscall::Write.raw(),
            a2(master, b"again\n".as_ptr() as u64, 6),
        ) != Some(6)
        {
            close(slave);
            close(master);
            return Err("second master write failed");
        }
        if call(
            Syscall::Ioctl.raw(),
            a2(master, TCSETSF2, t2.as_ptr() as u64),
        ) != Some(0)
        {
            close(slave);
            close(master);
            return Err("TCSETSF2 on master failed");
        }
        if call(
            Syscall::Read.raw(),
            a2(slave, rbuf.as_mut_ptr() as u64, rbuf.len() as u64),
        ) != Some(EAGAIN)
        {
            close(slave);
            close(master);
            return Err("TCSETSF2 on master did not discard queued input");
        }

        // Sanity: new input after flush is readable normally.
        if call(
            Syscall::Write.raw(),
            a2(master, b"fresh\n".as_ptr() as u64, 6),
        ) != Some(6)
        {
            close(slave);
            close(master);
            return Err("post-flush master write failed");
        }
        let n = call(
            Syscall::Read.raw(),
            a2(slave, rbuf.as_mut_ptr() as u64, rbuf.len() as u64),
        );
        close(slave);
        close(master);
        if n != Some(6) || &rbuf[..6] != b"fresh\n" {
            return Err("post-flush slave read did not return fresh input");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_tcsetsf2_flushes_queued_input
);

/// `iterate_tty_write` on a master with `O_NONBLOCK`: what fits is taken, then
/// EAGAIN, with no slave open as with one. `writev(2)` is one such write.
fn smoke_abi_pty_nonblocking_master_write() -> TestResult {
    with_setup(|| {
        const TCSETS: u64 = 0x5402;
        const F_SETFL: u64 = 4;
        const O_NONBLOCK: u64 = 0o4000;
        /// The flip-buffer limit and n_tty's buffer less one byte.
        const QUEUE: i64 = 8192 + 4095;
        let (master, index) = open_master()?;
        let ioctl = |cmd: u64, arg: u64| call(Syscall::Ioctl.raw(), a2(master, cmd, arg));
        // Raw: no line editing, no echo.
        let mut termios = [0u8; 64];
        if ioctl(TCGETS, termios.as_mut_ptr() as u64) != Some(0) {
            return Err("TCGETS failed");
        }
        termios[0..4].fill(0);
        termios[12..16].fill(0);
        if ioctl(TCSETS, termios.as_mut_ptr() as u64) != Some(0)
            || call(Syscall::Fcntl.raw(), a2(master, F_SETFL, O_NONBLOCK)) != Some(0)
        {
            return Err("could not make the pty raw and the master non-blocking");
        }
        let mut data = alloc::vec![b'x'; 40000];
        let len = data.len() as u64;
        let data = data.as_mut_ptr() as u64;
        let write = || call(Syscall::Write.raw(), a2(master, data, len));
        if write() != Some(QUEUE) || write() != Some(EAGAIN) {
            return Err("a master write must take what fits and then be EAGAIN");
        }
        let path = alloc::format!("/dev/pts/{index}\0");
        let slave = call_open(path.as_ptr() as u64, O_RDWR | O_NOCTTY)
            .and_then(|fd| u64::try_from(fd).ok())
            .ok_or("open(/dev/pts/N) failed")?;
        if call(Syscall::Read.raw(), a2(slave, data, len)) != Some(QUEUE) {
            return Err("the slave did not read all that the master wrote");
        }
        let vector = [data, 100u64, data, 3000u64];
        if call(Syscall::Writev.raw(), a2(master, vector.as_ptr() as u64, 2)) != Some(3100)
            || call(Syscall::Read.raw(), a2(slave, data, len)) != Some(3100)
        {
            return Err("writev to the master did not arrive whole");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_nonblocking_master_write);

/// Console `TCFLSH`/`TCXONC` argument validation: Linux
/// `drivers/tty/tty_ioctl.c` accepts TCIFLUSH(0)/TCOFLUSH(1)/
/// TCIOFLUSH(2) for TCFLSH and TCOOFF(0)/TCOON(1)/TCIOFF(2)/TCION(3)
/// for TCXONC, and answers -EINVAL for anything else. The pty path
/// already validated; the console paths accepted any argument, so a
/// malformed tcflush/tcflow selector reported success.
fn smoke_abi_pty_console_tcflsh_tcxonc_validate_arg() -> TestResult {
    with_setup(|| {
        const TCFLSH: u64 = 0x540B;
        const TCXONC: u64 = 0x540A;
        let console = match call_open(c"/dev/console".as_ptr() as u64, O_RDWR | O_NOCTTY) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("open(/dev/console) failed"),
        };
        let mut outcome = Ok(());
        for arg in 0..=2u64 {
            if call(Syscall::Ioctl.raw(), a2(console, TCFLSH, arg)) != Some(0) {
                outcome = Err("TCFLSH with a valid queue selector must succeed");
            }
        }
        for arg in 0..=3u64 {
            if call(Syscall::Ioctl.raw(), a2(console, TCXONC, arg)) != Some(0) {
                outcome = Err("TCXONC with a valid flow action must succeed");
            }
        }
        if call(Syscall::Ioctl.raw(), a2(console, TCFLSH, 3)) != Some(-22) {
            outcome = Err("TCFLSH(3) on the console must be -EINVAL");
        }
        if call(Syscall::Ioctl.raw(), a2(console, TCXONC, 4)) != Some(-22) {
            outcome = Err("TCXONC(4) on the console must be -EINVAL");
        }
        close(console);
        outcome
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_console_tcflsh_tcxonc_validate_arg
);

/// An ioctl's pointer is checked by the device it reaches, not by `sys_ioctl`:
/// a kernel address and an unmapped user address are both `-EFAULT` on a pty,
/// and the kernel address is not written.
#[cfg(feature = "kernel-test")]
fn smoke_abi_pty_ioctl_bad_pointer_is_efault() -> TestResult {
    use narf_filesystem::uaccess::kernel_test_buffers::{is_kernel_address, StrictUserCopies};
    const TIOCGWINSZ: u64 = 0x5413;
    const TIOCSWINSZ: u64 = 0x5414;
    const EFAULT: i64 = -14;
    /// In the user half, and mapped by nothing.
    const UNMAPPED: u64 = 0x0000_6fff_0000_0000;
    let mut memory = alloc::vec![0xA5u8; 64];
    let kernel = memory.as_mut_ptr() as u64;
    if !is_kernel_address(kernel as usize) {
        return TestResult::Skip("the heap is not in the kernel half here");
    }
    let result = with_setup(|| {
        let (master, _) = open_master()?;
        let mut outcome = Ok(());
        {
            let _strict = StrictUserCopies::new();
            for cmd in [TIOCGPTN, TCGETS, TIOCGWINSZ, TIOCSWINSZ] {
                if call(Syscall::Ioctl.raw(), a2(master, cmd, kernel)) != Some(EFAULT) {
                    outcome = Err("a pty ioctl with a kernel pointer must be -EFAULT");
                }
                if call(Syscall::Ioctl.raw(), a2(master, cmd, UNMAPPED)) != Some(EFAULT) {
                    outcome = Err("a pty ioctl with an unmapped pointer must be -EFAULT");
                }
            }
        }
        close(master);
        outcome
    });
    if memory.iter().any(|b| *b != 0xA5) {
        return TestResult::Fail("a refused pty ioctl wrote to kernel memory");
    }
    result
}
#[cfg(feature = "kernel-test")]
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_ioctl_bad_pointer_is_efault);

/// Job control on a console tty follows the rules of any other terminal
/// (`tiocsctty`, `tiocspgrp`, `tty_open_proc_set_tty`): one session has it,
/// that session alone sets its foreground group, to a group of its own, and
/// another can acquire it once the first has let go, and then the first's
/// members are not its background readers. `VT_ACTIVATE` and `KDSETMODE` need
/// the terminal to be the caller's, or CAP_SYS_TTY_CONFIG.
fn smoke_abi_pty_console_job_control() -> TestResult {
    with_setup(|| {
        const OWNER: u64 = 0x6B10_0001;
        const OTHER: u64 = 0x6B10_0002;
        const MEMBER: u64 = 0x6B10_0003;
        let reader = crate::handlers::foreground_task();
        let port = &narf_filesystem::console_tty::VT;
        let saved = port.fg_pgrp();
        narf_filesystem::vt::__reset_for_test();
        for task in [OWNER, OTHER, MEMBER] {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, task);
            crate::handlers::register_task_to_pid(task, task);
            crate::handlers::register_pid_task_mapping(task, task);
            // A session of its own, with no terminal and no capability.
            crate::handlers::__test_set_sid(task, task);
            crate::handlers::__test_set_pgid(task, task);
            crate::handlers::detach_controlling_tty(task);
            crate::handlers::__test_set_caps(task, 0, 0);
        }
        // In the owner's session, in a group of its own.
        crate::handlers::__test_set_sid(MEMBER, OWNER);
        let outcome = console_job_control(OWNER, OTHER, MEMBER, port);
        set_task(FAKE_TASK);
        crate::handlers::note_console_reader(reader);
        port.set_fg_pgrp(saved);
        narf_filesystem::vt::__reset_for_test();
        for task in [OWNER, OTHER, MEMBER] {
            crate::task::release_task(task);
        }
        outcome
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_console_job_control);

/// Each `/dev/tty<n>` is a terminal of its own: a session has one while
/// another has the next, with a foreground group of its own. A session that has
/// a terminal keeps it (`tiocsctty`) until CAP_SYS_ADMIN takes it with a
/// `TIOCSCTTY` argument of 1, and then nobody in that session has it.
fn smoke_abi_pty_each_vt_has_its_own_session() -> TestResult {
    with_setup(|| {
        const FIRST: u64 = 0x6B20_0001;
        const SECOND: u64 = 0x6B20_0002;
        const THIEF: u64 = 0x6B20_0003;
        const MEMBER: u64 = 0x6B20_0004;
        const TASKS: [u64; 4] = [FIRST, SECOND, THIEF, MEMBER];
        const CAP_SYS_ADMIN: u64 = 1 << 21;
        // Whoever a test before this gave a VT to does not have it.
        narf_filesystem::vt::__reset_for_test();
        let ports = [1, 2].map(narf_filesystem::console_tty::vt_port);
        let saved = ports.map(|port| port.fg_pgrp());
        for task in TASKS {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, task);
            crate::handlers::register_task_to_pid(task, task);
            crate::handlers::register_pid_task_mapping(task, task);
            crate::handlers::__test_set_sid(task, task);
            crate::handlers::__test_set_pgid(task, task);
            crate::handlers::detach_controlling_tty(task);
            crate::handlers::__test_set_caps(task, 0, 0);
        }
        crate::handlers::__test_set_sid(MEMBER, FIRST);
        crate::handlers::__test_set_caps(THIEF, CAP_SYS_ADMIN, CAP_SYS_ADMIN);
        let outcome = vt_sessions(FIRST, SECOND, THIEF, MEMBER);
        set_task(FAKE_TASK);
        for (port, pgrp) in ports.into_iter().zip(saved) {
            port.set_fg_pgrp(pgrp);
        }
        narf_filesystem::vt::__reset_for_test();
        for task in TASKS {
            crate::task::release_task(task);
        }
        outcome
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_each_vt_has_its_own_session);

fn vt_sessions(first: u64, second: u64, thief: u64, member: u64) -> Result<(), &'static str> {
    const TIOCSCTTY: u64 = 0x540E;
    const TIOCGPGRP: u64 = 0x540F;

    let acquire = |fd: u64, arg: u64| call(Syscall::Ioctl.raw(), a2(fd, TIOCSCTTY, arg));
    let foreground = |fd: u64| {
        let mut id = -1i32;
        call(
            Syscall::Ioctl.raw(),
            a2(fd, TIOCGPGRP, &mut id as *mut i32 as u64),
        )
        .map(|rc| if rc == 0 { i64::from(id) } else { rc })
    };
    let open = |path: &core::ffi::CStr| {
        call_open(path.as_ptr() as u64, O_RDWR | O_NOCTTY)
            .and_then(|fd| u64::try_from(fd).ok())
            .ok_or("open of a virtual terminal failed")
    };

    set_task(first);
    let one = open(c"/dev/tty1")?;
    if acquire(one, 0) != Some(0) {
        return Err("a session leader could not acquire a free tty1");
    }
    crate::handlers::ctty_fork(first, member);

    set_task(second);
    let two = open(c"/dev/tty2")?;
    if acquire(two, 0) != Some(0) || foreground(two) != Some(second as i64) {
        return Err("tty2 was not free while another session has tty1");
    }
    if foreground(open(c"/dev/tty1")?) != Some(ENOTTY) {
        return Err("tty1 passed for the terminal of a session that has tty2");
    }

    set_task(thief);
    let taken = open(c"/dev/tty1")?;
    if acquire(taken, 0) != Some(EPERM) {
        return Err("a held terminal changed hands without an argument of 1");
    }
    if acquire(taken, 1) != Some(0) || foreground(taken) != Some(thief as i64) {
        return Err("CAP_SYS_ADMIN could not take a held terminal");
    }

    set_task(first);
    if foreground(one) != Some(ENOTTY) {
        return Err("the session that lost its terminal still has it");
    }
    set_task(member);
    if call_open(c"/dev/tty".as_ptr() as u64, O_RDWR) != Some(ENXIO) {
        return Err("/dev/tty still opened a terminal the session lost");
    }
    set_task(second);
    if foreground(two) != Some(second as i64) {
        return Err("a change on tty1 reached the session on tty2");
    }
    Ok(())
}

fn console_job_control(
    owner: u64,
    other: u64,
    member: u64,
    port: &narf_filesystem::console_tty::TtyPort,
) -> Result<(), &'static str> {
    const TIOCSCTTY: u64 = 0x540E;
    const TIOCGPGRP: u64 = 0x540F;
    const TIOCSPGRP: u64 = 0x5410;
    const TIOCNOTTY: u64 = 0x5422;
    const TIOCGSID: u64 = 0x5429;
    const VT_ACTIVATE: u64 = 0x5606;
    const KDSETMODE: u64 = 0x4B3A;
    const KDSKBMODE: u64 = 0x4B45;
    const KDSKBENT: u64 = 0x4B47;
    const KDSETKEYCODE: u64 = 0x4B4D;
    const KDSIGACCEPT: u64 = 0x4B4E;
    const KDSKBDIACRUC: u64 = 0x4BFB;
    const K_UNICODE: u64 = 3;
    const O_NONBLOCK: u64 = 0o4000;

    let ioctl = |fd: u64, cmd: u64, arg: u64| call(Syscall::Ioctl.raw(), a2(fd, cmd, arg));
    let get = |fd: u64, cmd: u64| {
        let mut id = -1i32;
        ioctl(fd, cmd, &mut id as *mut i32 as u64)
            .map(|rc| if rc == 0 { i64::from(id) } else { rc })
    };
    let set_fg = |fd: u64, pgrp: u64| {
        let mut id = pgrp as i32;
        ioctl(fd, TIOCSPGRP, &mut id as *mut i32 as u64)
    };
    let open_tty1 = |flags: u64| {
        call_open(c"/dev/tty1".as_ptr() as u64, flags)
            .and_then(|fd| u64::try_from(fd).ok())
            .ok_or("open(/dev/tty1) failed")
    };

    // MAX_DIACR entries: what is too many for whom the ioctl is allowed.
    let mut accents = 256u32;
    let accents = &mut accents as *mut u32 as u64;
    // `struct kbentry`: key 30 of the plain table.
    let mut entry = [0u8, 30, 0x61, 0];
    let entry = entry.as_mut_ptr() as u64;
    // `struct kbkeycode`: a scancode that no keyboard has.
    let mut keycode = [u32::MAX, 30];
    let keycode = keycode.as_mut_ptr() as u64;

    set_task(owner);
    let mine = open_tty1(O_RDWR | O_NOCTTY)?;
    if get(mine, TIOCGSID) != Some(ENOTTY)
        || get(mine, TIOCGPGRP) != Some(ENOTTY)
        || set_fg(mine, owner) != Some(ENOTTY)
        || ioctl(mine, TIOCNOTTY, 0) != Some(ENOTTY)
        || ioctl(mine, VT_ACTIVATE, 1) != Some(EPERM)
        || ioctl(mine, KDSETMODE, 0) != Some(EPERM)
        || ioctl(mine, KDSKBMODE, K_UNICODE) != Some(EPERM)
        || ioctl(mine, KDSKBDIACRUC, accents) != Some(EPERM)
    {
        return Err("a console that is not the caller's terminal obeyed it");
    }
    if ioctl(mine, TIOCSCTTY, 0) != Some(0)
        || get(mine, TIOCGSID) != Some(owner as i64)
        || get(mine, TIOCGPGRP) != Some(owner as i64)
    {
        return Err("a session leader could not acquire a free console");
    }
    if set_fg(mine, owner) != Some(0)
        || ioctl(mine, VT_ACTIVATE, 1) != Some(0)
        || ioctl(mine, KDSETMODE, 0) != Some(0)
        || ioctl(mine, KDSKBMODE, K_UNICODE) != Some(0)
        || ioctl(mine, KDSKBDIACRUC, accents) != Some(EINVAL)
    {
        return Err("the console did not obey the session that has it");
    }
    // The key map is every VT's, and so are the keyboards; a kbrequest signal needs
    // CAP_KILL too.
    if ioctl(mine, KDSKBENT, entry) != Some(EPERM)
        || ioctl(mine, KDSETKEYCODE, keycode) != Some(EPERM)
        || ioctl(mine, KDSIGACCEPT, 28) != Some(EPERM)
    {
        return Err("having the terminal stood in for a capability");
    }
    if set_fg(mine, 0x6BFF_FFF0) != Some(ESRCH) || set_fg(mine, other) != Some(EPERM) {
        return Err("TIOCSPGRP accepted a group that is not in the session");
    }

    crate::handlers::ctty_fork(owner, member);

    set_task(other);
    let theirs = open_tty1(O_RDWR)?;
    if ioctl(theirs, TIOCSCTTY, 1) != Some(EPERM)
        || set_fg(theirs, other) != Some(ENOTTY)
        || port.fg_pgrp() != owner
    {
        return Err("a console that a session has was taken from it");
    }

    set_task(owner);
    if ioctl(mine, TIOCNOTTY, 0) != Some(0) || set_fg(mine, owner) != Some(ENOTTY) {
        return Err("TIOCNOTTY left the console with the session");
    }
    if port.fg_pgrp() != 0 || !has_sighup(owner) {
        return Err("TIOCNOTTY did not tell the foreground group");
    }
    set_task(other);
    let theirs = open_tty1(O_RDWR)?;
    if get(theirs, TIOCGPGRP) != Some(other as i64) || port.fg_pgrp() != other {
        return Err("opening a free console did not make it the leader's terminal");
    }

    set_task(member);
    let lost = open_tty1(O_RDWR | O_NOCTTY | O_NONBLOCK)?;
    let mut byte = 0u8;
    let read = call(
        Syscall::Read.raw(),
        a2(lost, &mut byte as *mut u8 as u64, 1),
    );
    if read == Some(EINTR) {
        return Err("a console the session lost stopped a member that read it");
    }

    // The leader exits with the member's group in the foreground.
    crate::handlers::__test_set_sid(member, other);
    crate::handlers::ctty_fork(other, member);
    set_task(other);
    if set_fg(theirs, member) != Some(0) || has_sighup(member) {
        return Err("the second leader could not set its foreground group");
    }
    crate::handlers::disassociate_ctty(other, true);
    if !has_sighup(member) || port.fg_pgrp() != 0 {
        return Err("the exit of a console's leader must hang up on the foreground group");
    }
    if crate::handlers::task_ctty(member).is_some() {
        return Err("a member kept the console of a leader that exited");
    }
    Ok(())
}

/// SIGHUP is pending for `task`.
fn has_sighup(task: u64) -> bool {
    has_signal(task, 1)
}

fn has_signal(task: u64, signum: u32) -> bool {
    crate::handlers::signal_pending_of(task) & crate::handlers::sig_bit(signum) != 0
}

/// The leaders of two sessions, and a job of the first.
const LEADER: u64 = 0x6B20_0001;
const OTHER: u64 = 0x6B20_0002;
const JOB: u64 = 0x6B20_0003;
const TIOCSCTTY: u64 = 0x540E;
const TIOCGPGRP: u64 = 0x540F;
const TIOCSPGRP: u64 = 0x5410;
const TIOCNOTTY: u64 = 0x5422;
const O_RDONLY: u64 = 0;
const O_WRONLY: u64 = 1;

/// Run `body` with [`LEADER`], [`OTHER`] and [`JOB`], none of which has a
/// controlling terminal.
fn with_sessions(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        for task in [LEADER, OTHER, JOB] {
            crate::task::release_task(task);
            let _ = crate::task::Task::new_registered(task, task);
            crate::handlers::register_task_to_pid(task, task);
            crate::handlers::register_pid_task_mapping(task, task);
            crate::handlers::__test_set_sid(task, task);
            crate::handlers::__test_set_pgid(task, task);
            crate::handlers::detach_controlling_tty(task);
        }
        // A group of its own, in the first session.
        crate::handlers::__test_set_sid(JOB, LEADER);
        let outcome = body();
        set_task(FAKE_TASK);
        for task in [LEADER, OTHER, JOB] {
            crate::task::release_task(task);
        }
        crate::handlers::parent_of_remove(JOB);
        // Closes the ptys, with nobody left to tell.
        fd::__test_reset();
        crate::handlers::__test_ctty_reset();
        crate::handlers::__test_sid_reset();
        crate::handlers::__test_pgid_reset();
        outcome
    })
}

/// Open the slave `index` as the current task.
fn open_slave(index: u32, flags: u64) -> Result<u64, &'static str> {
    let path = alloc::format!("/dev/pts/{index}\0");
    call_open(path.as_ptr() as u64, flags)
        .and_then(|fd| u64::try_from(fd).ok())
        .ok_or("open(/dev/pts/N) failed")
}

fn tty_ioctl(fd: u64, cmd: u64, arg: u64) -> Option<i64> {
    call(Syscall::Ioctl.raw(), a2(fd, cmd, arg))
}

/// `tcgetpgrp`: the group, or the negative errno.
fn foreground(fd: u64) -> Option<i64> {
    let mut pgrp = -1i32;
    let rc = tty_ioctl(fd, TIOCGPGRP, &mut pgrp as *mut i32 as u64)?;
    Some(if rc == 0 { i64::from(pgrp) } else { rc })
}

fn set_foreground(fd: u64, pgrp: u64) -> Option<i64> {
    let mut pgrp = pgrp as i32;
    tty_ioctl(fd, TIOCSPGRP, &mut pgrp as *mut i32 as u64)
}

/// `task` has no controlling terminal: `/dev/tty` is ENXIO.
fn is_detached(task: u64) -> bool {
    set_task(task);
    call_open(c"/dev/tty".as_ptr() as u64, O_RDWR | O_NOCTTY) == Some(ENXIO)
}

/// `tty_open_proc_set_tty` and `tiocsctty` for a pty: the leader that opens a
/// free slave for reading without O_NOCTTY has it, by path or by TIOCGPTPEER.
/// Another session takes it only with CAP_SYS_ADMIN and `arg == 1`, and then
/// the first has none.
fn smoke_abi_pty_open_takes_a_free_terminal() -> TestResult {
    with_sessions(|| {
        set_task(LEADER);
        let (master, index) = open_master()?;
        for task in [LEADER, OTHER, JOB] {
            crate::handlers::__test_set_caps(task, 0, 0);
        }
        for flags in [O_RDWR | O_NOCTTY, O_WRONLY] {
            let fd = open_slave(index, flags)?;
            if foreground(fd) != Some(ENOTTY) || !is_detached(LEADER) {
                return Err("an open with O_NOCTTY, or only for writing, took the terminal");
            }
        }
        let mine = open_slave(index, O_RDONLY)?;
        if foreground(mine) != Some(LEADER as i64) || is_detached(LEADER) {
            return Err("opening a free slave did not make it the leader's terminal");
        }
        crate::handlers::ctty_fork(LEADER, JOB);

        set_task(OTHER);
        let theirs = open_slave(index, O_RDWR)?;
        if foreground(theirs) != Some(ENOTTY)
            || tty_ioctl(theirs, TIOCSCTTY, 0) != Some(EPERM)
            || tty_ioctl(theirs, TIOCSCTTY, 1) != Some(EPERM)
        {
            return Err("a session took another's terminal without a capability");
        }
        const CAP_SYS_ADMIN: u64 = 1 << 21;
        crate::handlers::__test_set_caps(OTHER, CAP_SYS_ADMIN, CAP_SYS_ADMIN);
        if tty_ioctl(theirs, TIOCSCTTY, 0) != Some(EPERM)
            || tty_ioctl(theirs, TIOCSCTTY, 1) != Some(0)
            || foreground(theirs) != Some(OTHER as i64)
        {
            return Err("TIOCSCTTY with arg 1 and CAP_SYS_ADMIN must take the terminal");
        }
        if !is_detached(LEADER) || !is_detached(JOB) {
            return Err("the session that lost the terminal still has it");
        }

        set_task(OTHER);
        if tty_ioctl(theirs, TIOCNOTTY, 0) != Some(0) {
            return Err("TIOCNOTTY failed");
        }
        set_task(LEADER);
        let peer = |flags: u64| {
            tty_ioctl(master, TIOCGPTPEER, flags)
                .and_then(|fd| u64::try_from(fd).ok())
                .ok_or("TIOCGPTPEER failed")
        };
        if foreground(peer(O_RDWR | O_NOCTTY)?) != Some(ENOTTY) {
            return Err("TIOCGPTPEER with O_NOCTTY took the terminal");
        }
        if foreground(peer(O_RDWR)?) != Some(LEADER as i64) {
            return Err("TIOCGPTPEER did not take the free terminal");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_open_takes_a_free_terminal);

/// `TIOCNOTTY` on a pty (`no_tty`): only through the slave that is the caller's
/// terminal. A member gives it up for itself, the leader for its session, with
/// SIGHUP to the foreground group, and then it is free.
fn smoke_abi_pty_tiocnotty_gives_the_terminal_up() -> TestResult {
    with_sessions(|| {
        set_task(LEADER);
        let (master, index) = open_master()?;
        let mine = open_slave(index, O_RDWR)?;
        if set_foreground(mine, JOB) != Some(0) {
            return Err("the leader could not set its foreground group");
        }
        if tty_ioctl(master, TIOCNOTTY, 0) != Some(ENOTTY) {
            return Err("TIOCNOTTY through the master must be ENOTTY");
        }
        set_task(OTHER);
        let theirs = open_slave(index, O_RDWR)?;
        if tty_ioctl(theirs, TIOCNOTTY, 0) != Some(ENOTTY) {
            return Err("TIOCNOTTY on another session's terminal must be ENOTTY");
        }

        crate::handlers::ctty_fork(LEADER, JOB);
        set_task(JOB);
        let job_fd = open_slave(index, O_RDWR)?;
        if tty_ioctl(job_fd, TIOCNOTTY, 0) != Some(0) || !is_detached(JOB) || has_sighup(JOB) {
            return Err("a member's TIOCNOTTY must detach that member and signal nobody");
        }
        set_task(LEADER);
        if foreground(mine) != Some(JOB as i64) {
            return Err("a member's TIOCNOTTY took the terminal from the session");
        }

        crate::handlers::ctty_fork(LEADER, JOB);
        if tty_ioctl(mine, TIOCNOTTY, 0) != Some(0) || foreground(mine) != Some(ENOTTY) {
            return Err("TIOCNOTTY left the terminal with the leader");
        }
        if !has_sighup(JOB) || has_sighup(LEADER) || !is_detached(JOB) {
            return Err("the leader's TIOCNOTTY must hang up on the foreground group");
        }
        set_task(OTHER);
        let free = open_slave(index, O_RDWR)?;
        if foreground(free) != Some(OTHER as i64) {
            return Err("a terminal that was given up is not free");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_tiocnotty_gives_the_terminal_up
);

/// Who hears of the end of a session's terminal. The master closes
/// (`tty_signal_session_leader`): SIGHUP to the leader, and to the foreground
/// group when the leader exits. The leader exits (`disassociate_ctty`): SIGHUP
/// to the foreground group, and the terminal is free.
fn smoke_abi_pty_hangup_reaches_the_session() -> TestResult {
    with_sessions(|| {
        let mut byte = 0u8;
        let byte = &mut byte as *mut u8 as u64;
        set_task(LEADER);
        let (master, index) = open_master()?;
        let mine = open_slave(index, O_RDWR)?;
        crate::handlers::ctty_fork(LEADER, JOB);
        if set_foreground(mine, JOB) != Some(0) {
            return Err("the leader could not set its foreground group");
        }
        close(master);
        if !has_sighup(LEADER) || has_sighup(JOB) {
            return Err("closing the master must send SIGHUP to the leader alone");
        }
        if !is_detached(JOB) || !is_detached(LEADER) {
            return Err("the session kept a terminal whose master is closed");
        }
        if call(Syscall::Read.raw(), a2(mine, byte, 1)) != Some(0)
            || call(Syscall::Write.raw(), a2(mine, byte, 1)) != Some(EIO)
            || foreground(mine) != Some(EIO)
        {
            return Err("the slave is not hung up after the master closed");
        }
        crate::handlers::disassociate_ctty(LEADER, true);
        if !has_sighup(JOB) {
            return Err("the old foreground group outlived the leader without a SIGHUP");
        }

        crate::handlers::__test_signal_reset();
        crate::handlers::__test_set_sid(JOB, OTHER);
        set_task(OTHER);
        let (_master, index) = open_master()?;
        let theirs = open_slave(index, O_RDWR)?;
        crate::handlers::ctty_fork(OTHER, JOB);
        if set_foreground(theirs, JOB) != Some(0) {
            return Err("the second leader could not set its foreground group");
        }
        crate::handlers::disassociate_ctty(OTHER, true);
        if !has_sighup(JOB) || has_sighup(OTHER) || !is_detached(JOB) {
            return Err("the leader's exit must hang up on the foreground group alone");
        }
        // The pty is owned by its opener, as both are root here.
        set_task(LEADER);
        let next = open_slave(index, O_RDWR)?;
        if foreground(next) != Some(LEADER as i64) {
            return Err("the terminal of a session that ended is not free");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_hangup_reaches_the_session);

/// The master closes when the leader has given its session up already
/// (`tty_old_pgrp` finds nobody to keep it): the foreground group hears of it
/// at once.
fn smoke_abi_pty_hangup_without_a_leader_reaches_the_job() -> TestResult {
    with_sessions(|| {
        set_task(LEADER);
        let (master, index) = open_master()?;
        let mine = open_slave(index, O_RDWR)?;
        crate::handlers::ctty_fork(LEADER, JOB);
        if set_foreground(mine, JOB) != Some(0) {
            return Err("the leader could not set its foreground group");
        }
        crate::handlers::__test_set_sid(LEADER, OTHER);
        close(master);
        if !has_sighup(JOB) {
            return Err("the foreground group was left without a SIGHUP");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_hangup_without_a_leader_reaches_the_job
);

/// `tty_check_change`: a background group that changes its terminal gets
/// SIGTTOU, unless the caller blocks it. An orphaned one, which nobody could
/// continue, gets EIO, and EIO for a read too.
fn smoke_abi_pty_background_group_changes_nothing() -> TestResult {
    const TCSETS: u64 = 0x5402;
    const TCFLSH: u64 = 0x540B;
    const SIGTTOU: u32 = 22;
    with_sessions(|| {
        set_task(LEADER);
        let (master, index) = open_master()?;
        let _mine = open_slave(index, O_RDWR)?;
        crate::handlers::ctty_fork(LEADER, JOB);
        // The leader can continue its child's group.
        crate::handlers::__test_parent_of_set(JOB, LEADER);

        set_task(JOB);
        let fd = open_slave(index, O_RDWR)?;
        let mut termios = [0u8; 64];
        let termios = termios.as_mut_ptr() as u64;
        if tty_ioctl(fd, TCGETS, termios) != Some(0) || has_signal(JOB, SIGTTOU) {
            return Err("a background group must be able to read the termios");
        }
        for (cmd, arg) in [(TCSETS, termios), (TCFLSH, 0)] {
            if tty_ioctl(fd, cmd, arg) == Some(0) || !has_signal(JOB, SIGTTOU) {
                return Err("a background group changed the terminal without SIGTTOU");
            }
            crate::handlers::__test_signal_reset();
        }
        if set_foreground(fd, JOB) == Some(0) || !has_signal(JOB, SIGTTOU) {
            return Err("a background group took the foreground without SIGTTOU");
        }
        crate::handlers::__test_signal_reset();

        let ttou = crate::handlers::sig_bit(SIGTTOU);
        crate::handlers::set_signal_mask_for_task(JOB, ttou);
        if tty_ioctl(fd, TCSETS, termios) != Some(0) || has_signal(JOB, SIGTTOU) {
            return Err("with SIGTTOU blocked the change must go through");
        }
        crate::handlers::set_signal_mask_for_task(JOB, 0);

        crate::handlers::parent_of_remove(JOB);
        let mut byte = 0u8;
        let byte = &mut byte as *mut u8 as u64;
        if tty_ioctl(fd, TCSETS, termios) != Some(EIO)
            || set_foreground(fd, JOB) != Some(ENOTTY)
            || call(Syscall::Read.raw(), a2(fd, byte, 1)) != Some(EIO)
            || has_signal(JOB, SIGTTOU)
        {
            return Err("an orphaned background group must get an error and no signal");
        }

        set_task(LEADER);
        if tty_ioctl(master, TCSETS, termios) != Some(0) {
            return Err("the foreground group could not change the termios");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_background_group_changes_nothing
);

/// `n_tty_write`: a background group writes to its terminal, unless TOSTOP is
/// set: then it gets SIGTTOU and nothing is written.
fn smoke_abi_pty_tostop_stops_a_background_write() -> TestResult {
    const TCSETS: u64 = 0x5402;
    const TOSTOP: u8 = 0x01; // 0x100, in the second byte
    const SIGTTOU: u32 = 22;
    with_sessions(|| {
        set_task(LEADER);
        let (_master, index) = open_master()?;
        let mine = open_slave(index, O_RDWR)?;
        crate::handlers::ctty_fork(LEADER, JOB);
        crate::handlers::__test_parent_of_set(JOB, LEADER);
        let text = b"job".as_ptr() as u64;
        let write = |fd: u64| call(Syscall::Write.raw(), a2(fd, text, 3));

        set_task(JOB);
        let fd = open_slave(index, O_RDWR)?;
        if write(fd) != Some(3) || has_signal(JOB, SIGTTOU) {
            return Err("without TOSTOP a background group may write");
        }
        set_task(LEADER);
        let mut termios = [0u8; 64];
        if tty_ioctl(mine, TCGETS, termios.as_mut_ptr() as u64) != Some(0) {
            return Err("TCGETS failed");
        }
        // `c_lflag`.
        termios[13] |= TOSTOP;
        if tty_ioctl(mine, TCSETS, termios.as_mut_ptr() as u64) != Some(0) {
            return Err("TCSETS failed");
        }
        if write(mine) != Some(3) {
            return Err("TOSTOP is not for the foreground group");
        }
        set_task(JOB);
        if write(fd) == Some(3) || !has_signal(JOB, SIGTTOU) {
            return Err("with TOSTOP a background write must be SIGTTOU");
        }
        crate::handlers::__test_signal_reset();
        crate::handlers::set_signal_mask_for_task(JOB, crate::handlers::sig_bit(SIGTTOU));
        let blocked = write(fd);
        crate::handlers::set_signal_mask_for_task(JOB, 0);
        if blocked != Some(3) {
            return Err("with SIGTTOU blocked the write must go through");
        }
        crate::handlers::parent_of_remove(JOB);
        if write(fd) != Some(EIO) {
            return Err("an orphaned group's write with TOSTOP must be EIO");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_tostop_stops_a_background_write
);

/// `kill_orphaned_pgrp`: when the parent of a stopped job in its own session
/// exits, the job's group gets SIGHUP and goes on. One that is not stopped is
/// left alone.
fn smoke_abi_pty_orphaned_stopped_job_is_hung_up() -> TestResult {
    with_sessions(|| {
        set_task(OTHER);
        crate::handlers::__test_parent_of_set(JOB, LEADER);
        crate::handlers::__test_orphanize_children_of(LEADER);
        if has_sighup(JOB) {
            return Err("a running job was hung up when its parent exited");
        }
        crate::handlers::__test_parent_of_set(JOB, LEADER);
        let job = crate::task::task_get(JOB).ok_or("the job is gone")?;
        job.group_exec.stop.lock().stopped = true;
        crate::handlers::__test_orphanize_children_of(LEADER);
        if !has_sighup(JOB) || crate::jobctl::group_stop(JOB).stopped {
            return Err("a stopped job was left stopped with nobody to continue it");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_orphaned_stopped_job_is_hung_up
);

const SIGINT: u32 = 2;

/// Press a key, and let the keyboard task do what it does then.
fn press(code: narf_input::KeyCode, modifiers: narf_input::Modifiers) {
    let _ = narf_input::push_global(narf_input::InputEvent::Key(narf_input::KeyEvent {
        code,
        pressed: true,
        modifiers,
    }));
    narf_filesystem::console_tty::keyboard_work();
}

/// Run `body` with no input queued, VT 1 in the foreground and default termios on
/// every console, and leave them so.
fn with_consoles(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    let reset = || {
        narf_input::init_global_ring(64);
        narf_input::__reset_global_ring_for_test();
        narf_filesystem::vt::__reset_for_test();
        narf_filesystem::console_tty::__test_reset_cooked();
    };
    with_sessions(|| {
        reset();
        let outcome = body();
        reset();
        outcome
    })
}

/// ^C on a virtual terminal interrupts the foreground process group when the key
/// arrives, with nobody reading, and takes what was typed before it along. ^V
/// before it makes it a character like any other.
fn smoke_abi_pty_console_intr_needs_no_reader() -> TestResult {
    use narf_input::{KeyCode, Modifiers};
    with_consoles(|| {
        let port = narf_filesystem::console_tty::vt_port(1);
        port.set_fg_pgrp(JOB);
        press(KeyCode::A, Modifiers::EMPTY);
        press(KeyCode::V, Modifiers::CTRL);
        press(KeyCode::C, Modifiers::CTRL);
        let quoted = has_signal(JOB, SIGINT);
        press(KeyCode::C, Modifiers::CTRL);
        if quoted || !has_signal(JOB, SIGINT) {
            return Err("^C did not reach the foreground group when it was typed");
        }
        press(KeyCode::B, Modifiers::EMPTY);
        press(KeyCode::Enter, Modifiers::EMPTY);
        let mut buf = [0u8; 8];
        let len = port.read_into(&mut buf);
        if &buf[..len] != b"b\n" {
            return Err("^C did not drop what was typed before it");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_console_intr_needs_no_reader
);

/// The same on the serial line, whose bytes keep their order, and with the signal
/// character that the terminal has (`c_cc[VINTR]`), not always ^C.
fn smoke_abi_pty_serial_intr_needs_no_reader() -> TestResult {
    use narf_input::InputEvent;
    with_consoles(|| {
        let port = &narf_filesystem::console_tty::SERIAL;
        port.set_fg_pgrp(JOB);
        let receive = |bytes: &[u8]| {
            for &b in bytes {
                let _ = narf_input::push_global(InputEvent::AsciiByte(b));
            }
            narf_filesystem::console_tty::keyboard_work();
        };
        receive(b"ab");
        if port.readable_bytes() != 2 {
            return Err("typed bytes got lost");
        }
        receive(b"\x03cd");
        if !has_signal(JOB, SIGINT) {
            return Err("^C on the serial line waited for a reader");
        }
        let _ = narf_input::push_global(InputEvent::AsciiByte(b'\n'));
        let mut buf = [0u8; 8];
        let len = port.read_into(&mut buf);
        if &buf[..len] != b"cd\n" {
            return Err("the bytes after ^C are not what was typed");
        }

        crate::handlers::__test_signal_reset();
        let mut termios = port.termios();
        // c_cc[VINTR], behind the four flag words and c_line.
        termios[17] = 0x18;
        port.set_termios(termios);
        receive(b"\x03");
        if has_signal(JOB, SIGINT) {
            return Err("^C sent a signal though another character is INTR");
        }
        receive(b"\x18");
        if !has_signal(JOB, SIGINT) {
            return Err("the INTR character of the terminal sent no signal");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_serial_intr_needs_no_reader);

/// ^C on a terminal whose foreground group is empty, or that has none, does
/// nothing to whoever read another terminal (`isig`).
fn smoke_abi_pty_console_intr_stays_on_its_terminal() -> TestResult {
    use narf_input::{KeyCode, Modifiers};
    const NOBODY: u64 = 0x6B30_0001;
    with_consoles(|| {
        let reader = crate::handlers::foreground_task();
        narf_filesystem::console_tty::install_signal_hook(
            crate::handlers::maybe_deliver_signal_for_input,
        );
        // OTHER is at the serial line.
        crate::handlers::note_console_reader(OTHER);
        let mut byte = [0u8; 1];
        let _ = narf_filesystem::console_tty::SERIAL.read_into(&mut byte);
        let port = narf_filesystem::console_tty::vt_port(1);
        for pgrp in [NOBODY, 0] {
            port.set_fg_pgrp(pgrp);
            press(KeyCode::C, Modifiers::CTRL);
            // What poll(2) does with the input.
            let _ = port.poll_readable();
        }
        crate::handlers::note_console_reader(reader);
        if has_signal(OTHER, SIGINT) {
            return Err("^C on a terminal signalled the reader of another one");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/pty",
    smoke_abi_pty_console_intr_stays_on_its_terminal
);

/// ^S and Scroll Lock stop the output of a virtual terminal when the key arrives,
/// with nobody reading, and ^Q and Scroll Lock restart it, but not what `TCOOFF`
/// stopped. A write waits meanwhile, and `poll` does not report `POLLOUT`.
fn smoke_abi_pty_console_flow_control() -> TestResult {
    use narf_input::{KeyCode, Modifiers};
    const TCXONC: u64 = 0x540A;
    const O_NONBLOCK: u64 = 0o4000;
    with_consoles(|| {
        set_task(LEADER);
        let tty = call_open(c"/dev/tty1".as_ptr() as u64, O_RDWR | O_NONBLOCK)
            .and_then(|fd| u64::try_from(fd).ok())
            .ok_or("open(/dev/tty1) failed")?;
        let port = narf_filesystem::console_tty::vt_port(1);
        let write = || {
            let writable = port.poll_mask() & narf_filesystem::POLL_OUT != 0;
            match call(Syscall::Write.raw(), a2(tty, b"x".as_ptr() as u64, 1)) {
                Some(1) if writable => Some(true),
                Some(EAGAIN) if !writable => Some(false),
                _ => None,
            }
        };
        let hold = || {
            press(KeyCode::ScrollLock, Modifiers::EMPTY);
            let _ = narf_input::push_global(narf_input::InputEvent::Key(narf_input::KeyEvent {
                code: KeyCode::ScrollLock,
                pressed: false,
                modifiers: Modifiers::EMPTY,
            }));
            narf_filesystem::vt::kbd_lock_flags(1) & 1 != 0
        };
        press(KeyCode::A, Modifiers::EMPTY);
        press(KeyCode::S, Modifiers::CTRL);
        if write() != Some(false) {
            return Err("^S did not stop the output of the terminal");
        }
        press(KeyCode::Q, Modifiers::CTRL);
        if write() != Some(true) {
            return Err("^Q did not restart the output of the terminal");
        }
        if !hold() || write() != Some(false) || hold() || write() != Some(true) {
            return Err("Scroll Lock did not stop and restart the output");
        }
        if tty_ioctl(tty, TCXONC, 0) != Some(0) || write() != Some(false) {
            return Err("TCOOFF did not stop the output");
        }
        press(KeyCode::Q, Modifiers::CTRL);
        if write() != Some(false) {
            return Err("^Q restarted what TCOOFF stopped");
        }
        if tty_ioctl(tty, TCXONC, 1) != Some(0) || write() != Some(true) {
            return Err("TCOON did not restart the output");
        }
        // What else was typed is still there, and ^S and ^Q are not.
        press(KeyCode::Enter, Modifiers::EMPTY);
        let mut line = [0u8; 8];
        let len = port.read_into(&mut line);
        if line[..len] != *b"a\n" {
            return Err("the line that was typed around ^S and ^Q is not what was typed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_console_flow_control);

/// `VT_LOCKSWITCH` keeps the VT in the foreground there, against keys and
/// `VT_ACTIVATE`, until `VT_UNLOCKSWITCH`. Both need CAP_SYS_TTY_CONFIG, also on
/// the caller's own terminal.
fn smoke_abi_pty_vt_lockswitch() -> TestResult {
    use narf_input::{KeyCode, Modifiers};
    const VT_ACTIVATE: u64 = 0x5606;
    const VT_LOCKSWITCH: u64 = 0x560B;
    const VT_UNLOCKSWITCH: u64 = 0x560C;
    const CAP_SYS_TTY_CONFIG: u64 = 1 << 26;
    with_consoles(|| {
        set_task(LEADER);
        let tty = call_open(c"/dev/tty1".as_ptr() as u64, O_RDWR)
            .and_then(|fd| u64::try_from(fd).ok())
            .ok_or("open(/dev/tty1) failed")?;
        let active = narf_filesystem::vt::active_vt;
        crate::handlers::__test_set_caps(LEADER, 0, 0);
        if tty_ioctl(tty, VT_ACTIVATE, 64) != Some(ENXIO) {
            return Err("VT_ACTIVATE(64) must be ENXIO");
        }
        if tty_ioctl(tty, VT_LOCKSWITCH, 0) != Some(EPERM)
            || tty_ioctl(tty, VT_ACTIVATE, 2) != Some(0)
            || active() != 2
        {
            return Err("VT_LOCKSWITCH worked without CAP_SYS_TTY_CONFIG");
        }
        crate::handlers::__test_set_caps(LEADER, CAP_SYS_TTY_CONFIG, CAP_SYS_TTY_CONFIG);
        if tty_ioctl(tty, VT_LOCKSWITCH, 0) != Some(0) || tty_ioctl(tty, VT_ACTIVATE, 1) != Some(0)
        {
            return Err("VT_LOCKSWITCH, or VT_ACTIVATE after it, failed");
        }
        press(KeyCode::F1, Modifiers::ALT);
        if active() != 2 {
            return Err("the VT was left though switching is locked");
        }
        if tty_ioctl(tty, VT_UNLOCKSWITCH, 0) != Some(0) {
            return Err("VT_UNLOCKSWITCH failed");
        }
        press(KeyCode::F1, Modifiers::ALT);
        if active() != 1 {
            return Err("switching stayed locked");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_vt_lockswitch);

const CTRL_ALT_DEL: &[u8] = b"/proc/sys/kernel/ctrl-alt-del\0";
const CAD_PID: &[u8] = b"/proc/sys/kernel/cad_pid\0";

/// Write `value` to the sysctl file `path` and return write(2)'s answer, or read
/// the number in it.
fn sysctl(path: &[u8], value: Option<&[u8]>) -> i64 {
    let Some(fd) = call_open(path.as_ptr() as u64, if value.is_some() { 1 } else { 0 }) else {
        return i64::MIN;
    };
    if fd < 0 {
        return fd;
    }
    let mut buf = [0u8; 32];
    let (nr, ptr, len) = match value {
        Some(value) => (Syscall::Write.raw(), value.as_ptr() as u64, value.len()),
        None => (Syscall::Read.raw(), buf.as_mut_ptr() as u64, buf.len()),
    };
    let n = call(nr, a2(fd as u64, ptr, len as u64)).unwrap_or(i64::MIN);
    let _ = call(Syscall::Close.raw(), a0(fd as u64));
    if value.is_some() || n < 0 {
        return n;
    }
    core::str::from_utf8(&buf[..n as usize])
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(i64::MIN)
}

/// Ctrl+Alt+Del sends SIGINT to init once init has asked for that
/// (`reboot(LINUX_REBOOT_CMD_CAD_OFF)`), or to the process that
/// `/proc/sys/kernel/cad_pid` names.
fn smoke_abi_pty_ctrl_alt_del_signals_init() -> TestResult {
    use crate::handlers::INIT_PID;
    use narf_input::{KeyCode, Modifiers};
    const TASK: u64 = 0x6B30_0002;
    with_consoles(|| {
        if crate::handlers::pid_to_task_raw(INIT_PID).is_some() {
            return Err("the test needs pid 1 for itself");
        }
        if call(Syscall::Reboot.raw(), a2(0xfee1_dead, 672_274_793, 0)) != Some(0) {
            return Err("reboot(CAD_OFF) failed");
        }
        crate::task::release_task(TASK);
        let _ = crate::task::Task::new_registered(TASK, INIT_PID);
        crate::handlers::register_pid_task_mapping(INIT_PID, TASK);
        // Another test may have had a pid 1 that ended, unlike init: the signal
        // went to that one.
        if sysctl(CAD_PID, Some(b"1\n")) != 2 {
            return Err("cad_pid does not take pid 1");
        }
        // Without a handler init gets only what it has blocked.
        set_task(TASK);
        let mut mask = crate::handlers::sig_bit(SIGINT);
        let blocked = call(
            Syscall::Sigprocmask.raw(),
            a3(0, &mut mask as *mut u64 as u64, 0, 8),
        );
        press(KeyCode::Delete, Modifiers::CTRL | Modifiers::ALT);
        let signalled = has_signal(TASK, SIGINT);
        // `ctrl-alt-del` shows what reboot(2) set, and `cad_pid` takes a process.
        set_task(FAKE_TASK);
        let was = [sysctl(CTRL_ALT_DEL, None), sysctl(CAD_PID, None)];
        let nobody = sysctl(CAD_PID, Some(b"2147483000\n"));
        let named = sysctl(CAD_PID, Some(alloc::format!("{JOB}\n").as_bytes()));
        press(KeyCode::Delete, Modifiers::CTRL | Modifiers::ALT);
        let named_signalled = has_signal(JOB, SIGINT);
        let back = [
            sysctl(CAD_PID, Some(b"1\n")),
            sysctl(CTRL_ALT_DEL, Some(b"1\n")),
            sysctl(CTRL_ALT_DEL, None),
        ];
        crate::task::release_task(TASK);
        if blocked != Some(0) || !signalled {
            return Err("Ctrl+Alt+Del did not signal init");
        }
        if was != [0, 1] || back != [2, 2, 1] {
            return Err("ctrl-alt-del or cad_pid does not show what was set");
        }
        if nobody != ESRCH || named <= 0 || !named_signalled {
            return Err("Ctrl+Alt+Del did not signal the process of cad_pid");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_ctrl_alt_del_signals_init);

/// `vhangup(2)`, `TIOCVHANGUP` and the exit of the leader on a virtual
/// terminal, as `getty@.service` and login(1) need them: the files that are open
/// on it are hung up, and the terminal is free for the next session.
fn smoke_abi_pty_console_hangup() -> TestResult {
    const TIOCVHANGUP: u64 = 0x5437;
    with_sessions(|| {
        let port = narf_filesystem::console_tty::vt_port(1);
        let saved = port.fg_pgrp();
        narf_filesystem::vt::__reset_for_test();
        let open = |flags: u64| {
            call_open(c"/dev/tty1".as_ptr() as u64, flags)
                .and_then(|fd| u64::try_from(fd).ok())
                .ok_or("open(/dev/tty1) failed")
        };
        let mut byte = 0u8;
        let byte = &mut byte as *mut u8 as u64;
        let hung_up = |fd: u64| {
            call(Syscall::Read.raw(), a2(fd, byte, 1)) == Some(0)
                && call(Syscall::Write.raw(), a2(fd, byte, 1)) == Some(EIO)
                && call(Syscall::Write.raw(), a2(fd, byte, 0)) == Some(EIO)
                && foreground(fd) == Some(EIO)
                && set_foreground(fd, LEADER) == Some(ENOTTY)
        };
        let outcome = (|| {
            set_task(LEADER);
            let old = open(O_RDWR)?;
            crate::handlers::ctty_fork(LEADER, JOB);
            if foreground(old) != Some(LEADER as i64) || set_foreground(old, JOB) != Some(0) {
                return Err("the leader did not get the free terminal");
            }
            if call(Syscall::Vhangup.raw(), a0(0)) != Some(0) || !hung_up(old) {
                return Err("vhangup left a file of the terminal in use");
            }
            if !has_sighup(LEADER) || has_sighup(JOB) || port.fg_pgrp() != 0 {
                return Err("vhangup must send SIGHUP to the leader alone");
            }
            if !is_detached(JOB) || !is_detached(LEADER) {
                return Err("vhangup left the terminal with the session");
            }

            crate::handlers::__test_signal_reset();
            let new = open(O_RDWR)?;
            crate::handlers::ctty_fork(LEADER, JOB);
            if foreground(new) != Some(LEADER as i64) || set_foreground(new, JOB) != Some(0) {
                return Err("the terminal cannot be opened again after vhangup");
            }
            if call(Syscall::Write.raw(), a2(new, byte, 0)) != Some(0) {
                return Err("a write of no bytes to a terminal in use must be 0");
            }
            set_task(JOB);
            let kept = open(O_RDWR | O_NOCTTY)?;
            crate::handlers::disassociate_ctty(LEADER, true);
            if !hung_up(kept) || !has_sighup(JOB) || has_sighup(LEADER) {
                return Err("the leader's exit must hang up the terminal and its group");
            }

            set_task(OTHER);
            let next = open(O_RDWR)?;
            if foreground(next) != Some(OTHER as i64) {
                return Err("the terminal of a session that ended is not free");
            }
            crate::handlers::__test_set_caps(OTHER, 0, 0);
            if tty_ioctl(next, TIOCVHANGUP, 0) != Some(EPERM)
                || foreground(next) != Some(OTHER as i64)
            {
                return Err("TIOCVHANGUP worked without CAP_SYS_ADMIN");
            }
            const CAP_SYS_ADMIN: u64 = 1 << 21;
            crate::handlers::__test_set_caps(OTHER, CAP_SYS_ADMIN, CAP_SYS_ADMIN);
            if tty_ioctl(next, TIOCVHANGUP, 0) != Some(0) || !hung_up(next) {
                return Err("TIOCVHANGUP left the terminal's file in use");
            }
            Ok(())
        })();
        port.set_fg_pgrp(saved);
        narf_filesystem::vt::__reset_for_test();
        outcome
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_console_hangup);

/// `vhangup(2)` on a pty, as login(1) uses it: the files open on the slave are
/// hung up, and the leader has the terminal again once it opens it again.
fn smoke_abi_pty_vhangup_then_open_again() -> TestResult {
    with_sessions(|| {
        set_task(LEADER);
        let (master, index) = open_master()?;
        let old = open_slave(index, O_RDWR)?;
        if call(Syscall::Vhangup.raw(), a0(0)) != Some(0) {
            return Err("vhangup failed");
        }
        let mut termios = [0u8; 64];
        let termios = termios.as_mut_ptr() as u64;
        if tty_ioctl(old, TCGETS, termios) != Some(EIO)
            || foreground(old) != Some(EIO)
            || set_foreground(old, LEADER) != Some(ENOTTY)
            || tty_ioctl(old, TIOCSCTTY, 0) != Some(EIO)
            || call(Syscall::Write.raw(), a2(old, termios, 0)) != Some(EIO)
        {
            return Err("vhangup left a file of the terminal in use");
        }
        if !has_sighup(LEADER) || !is_detached(LEADER) {
            return Err("vhangup left the terminal with the session");
        }
        let new = open_slave(index, O_RDWR)?;
        if foreground(new) != Some(LEADER as i64) || tty_ioctl(new, TCGETS, termios) != Some(0) {
            return Err("the terminal cannot be opened again after vhangup");
        }
        close(master);
        Ok(())
    })
}
kernel_test_in!("syscall_abi/pty", smoke_abi_pty_vhangup_then_open_again);
