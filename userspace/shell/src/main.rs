// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! NARF interactive shell.
//!
//! Reads keystrokes from `/dev/console` one byte at a time, builds
//! a line buffer, parses it with `parser::parse_line`, and dispatches
//! the resulting AST through `exec::execute`.
//!
//! Operators supported by the new parser (Wave 33):
//!
//!   `|`   pipeline           `>`   stdout redirect (truncate)
//!   `>>`  stdout append      `<`   stdin redirect
//!   `;`   command sequence   `&&`  and-short-circuit
//!   `||`  or-short-circuit   `&`   background
//!   `"…"` double-quoted arg  `'…'` single-quoted arg
//!   `\x`  backslash escape
//!
//! Built-in commands (run in-process without fork):
//!
//!   basic:  help echo uname pid pwd cd whoami hostname clear date env
//!           getenv true false exit :
//!   fs:     cat ls stat head wc mkdir rmdir rm mv touch
//!   proc:   sleep kill exec
//!   smoke:  termtest condwait polltest tcpwire pidtest flocktest
//!           mqtest proctest udptest entropytest shmtest tcptest
//!           socktest threads raise
//!
//! External commands search `/bin/<name>` after the built-in table.
//! The dispatch table lives in `dispatch_line` (built-ins only).
//! `exec::execute` handles the AST dispatch; `exec::dispatch_builtin_inproc`
//! reconstructs a flat line and calls back into `dispatch_line` so
//! all existing built-ins work unchanged.

#![no_std]
#![no_main]

mod parser;
mod exec;

use core::panic::PanicInfo;
use core::sync::atomic::AtomicU32;
use narf_libc as libc;

/// Counts signal-handler hits for the `raise` smoke command.
static RAISED: AtomicU32 = AtomicU32::new(0);

/// Path used by the `socktest` smoke command. Static so both the
/// listener thread and the connecter agree.
const SOCKTEST_PATH: &[u8] = b"/sock/test\0";

/// Build a sockaddr_un on the stack with the given path bytes.
/// Returns (struct, total length).
fn make_sockaddr_un(buf: &mut [u8; 110], path: &[u8]) -> u32 {
    // sa_family = 1 (AF_UNIX), little-endian u16
    buf[0] = 1;
    buf[1] = 0;
    #[allow(clippy::needless_range_loop)]
    let n = core::cmp::min(path.len(), 108);
    for i in 0..n {
        buf[2 + i] = path[i];
    }
    (2 + n) as u32
}

fn termtest_run(fd: i32) {
    let mut t1 = libc::termios::default();
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { libc::tcgetattr(0, &mut t1) };
    if r != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"termtest: tcgetattr failed\n"); }
        return;
    }
    let orig_lflag = t1.c_lflag;
    // Flip ECHO (bit 0x8) to verify round-trip.
    t1.c_lflag = orig_lflag ^ 0x8;
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { libc::tcsetattr(0, 0, &t1) };
    if r != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"termtest: tcsetattr failed\n"); }
        return;
    }
    let mut t2 = libc::termios::default();
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::tcgetattr(0, &mut t2) };
    if t2.c_lflag != orig_lflag ^ 0x8 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"termtest: c_lflag round-trip mismatch\n"); }
        return;
    }
    // Restore.
    t1.c_lflag = orig_lflag;
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::tcsetattr(0, 0, &t1) };
    // SAFETY: Valid memory or trusted environment
    unsafe { write_all(fd, b"termtest: ok (tcgetattr/tcsetattr round-trip)\n"); }
}

// Globals for condwait. The cond + mutex are static so the worker
// extern "C" fn can address them without a per-thread arg.
static mut CONDWAIT_MTX: libc::pthread_mutex_t = libc::pthread_mutex_t {
    locked: 0, _pad: 0, owner: 0,
};
static mut CONDWAIT_COND: libc::pthread_cond_t = libc::pthread_cond_t {
    _opaque: [0; 48],
};
static CONDWAIT_RELEASED: AtomicU32 = AtomicU32::new(0);
static CONDWAIT_HITS: AtomicU32 = AtomicU32::new(0);

extern "C" fn condwait_worker(_arg: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
    use core::sync::atomic::Ordering;
    // SAFETY: Valid memory or trusted environment
    unsafe {
        let _ = libc::pthread_mutex_lock(&raw mut CONDWAIT_MTX);
        // Wait until the main broadcasts and sets RELEASED.
        while CONDWAIT_RELEASED.load(Ordering::Acquire) == 0 {
            let _ = libc::pthread_cond_wait(
                &raw mut CONDWAIT_COND,
                &raw mut CONDWAIT_MTX,
            );
        }
        let _ = libc::pthread_mutex_unlock(&raw mut CONDWAIT_MTX);
    }
    CONDWAIT_HITS.fetch_add(1, core::sync::atomic::Ordering::SeqCst);
    core::ptr::null_mut()
}

fn condwait_run(fd: i32) {
    use core::sync::atomic::Ordering;
    const N: usize = 4;
    CONDWAIT_RELEASED.store(0, Ordering::SeqCst);
    CONDWAIT_HITS.store(0, Ordering::SeqCst);
    // SAFETY: Valid memory or trusted environment
    unsafe {
        CONDWAIT_MTX = libc::pthread_mutex_t { locked: 0, _pad: 0, owner: 0 };
        CONDWAIT_COND = libc::pthread_cond_t { _opaque: [0; 48] };
    }
    let mut tids = [0u64; N];
    for i in 0..N {
        let attr = core::ptr::null::<libc::pthread_attr_t>();
        // SAFETY: Valid memory or trusted environment
        let _ = unsafe {
            libc::pthread_create(
                &mut tids[i] as *mut u64,
                attr,
                condwait_worker,
                core::ptr::null_mut(),
            )
        };
    }
    // Let the workers reach pthread_cond_wait.
    // SAFETY: Valid memory or trusted environment
    unsafe { libc::usleep(50_000); }
    // Release them with a broadcast under the mutex (so the
    // RELEASED store can't race with the worker's loop).
    // SAFETY: Valid memory or trusted environment
    unsafe {
        let _ = libc::pthread_mutex_lock(&raw mut CONDWAIT_MTX);
        CONDWAIT_RELEASED.store(1, Ordering::Release);
        let _ = libc::pthread_cond_broadcast(&raw mut CONDWAIT_COND);
        let _ = libc::pthread_mutex_unlock(&raw mut CONDWAIT_MTX);
    }
    for i in 0..N {
        // SAFETY: Valid memory or trusted environment
        let _ = unsafe { libc::pthread_join(tids[i], core::ptr::null_mut()) };
    }
    let hits = CONDWAIT_HITS.load(Ordering::SeqCst);
    let mut buf = [0u8; 12];
    let s = u32_to_decimal(hits, &mut buf);
    // SAFETY: Valid memory or trusted environment
    unsafe {
        write_all(fd, b"condwait: hits=");
        write_all(fd, s);
        write_all(fd, b" expected=4\n");
    }
}

fn polltest_run(fd: i32) {
    // Step 1: create an eventfd, poll with 10ms timeout, expect 0.
    // SAFETY: Valid memory or trusted environment
    let efd = unsafe { libc::eventfd(0, 0) };
    if efd < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"polltest: eventfd() failed\n"); }
        return;
    }
    let mut pf = libc::pollfd { fd: efd, events: libc::POLLIN, revents: 0 };
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { libc::poll(&mut pf as *mut _, 1, 10) };
    if r != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"polltest: poll(empty)!=0\n"); }
        return;
    }
    // Step 2: write 1 to eventfd.
    let one_le: [u8; 8] = 1u64.to_le_bytes();
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::posix::write(efd, one_le.as_ptr() as *const _, 8)
    };
    if n != 8 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"polltest: write(efd) short\n"); }
        return;
    }
    // Step 3: poll, expect 1 ready.
    pf.revents = 0;
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { libc::poll(&mut pf as *mut _, 1, 100) };
    if r != 1 || (pf.revents & libc::POLLIN) == 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"polltest: poll after write != ready\n"); }
        return;
    }
    // Step 4: read counter, expect 1.
    let mut rbuf = [0u8; 8];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::posix::read(efd, rbuf.as_mut_ptr() as *mut _, 8)
    };
    if n != 8 || u64::from_le_bytes(rbuf) != 1 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"polltest: efd read != 1\n"); }
        return;
    }
    // Step 5: timerfd, 50ms one-shot, poll up to 200ms.
    // SAFETY: Valid memory or trusted environment
    let tfd = unsafe { libc::timerfd_create(1 /* CLOCK_MONOTONIC */, 0) };
    if tfd < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"polltest: timerfd_create failed\n"); }
        return;
    }
    // itimerspec { interval = 0, value = 50ms }.
    let its = libc::itimerspec {
        it_interval: libc::timespec { tv_sec: 0, tv_nsec: 0 },
        it_value:    libc::timespec { tv_sec: 0, tv_nsec: 50_000_000 },
    };
    // SAFETY: Valid memory or trusted environment
    let r = unsafe {
        libc::timerfd_settime(tfd, 0, &its as *const _, core::ptr::null_mut())
    };
    if r != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"polltest: timerfd_settime failed\n"); }
        return;
    }
    let mut tpf = libc::pollfd { fd: tfd, events: libc::POLLIN, revents: 0 };
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { libc::poll(&mut tpf as *mut _, 1, 200) };
    if r != 1 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"polltest: timerfd poll != ready\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(efd) };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(tfd) };
    // SAFETY: Valid memory or trusted environment
    unsafe { write_all(fd, b"polltest: ok (eventfd+timerfd+poll)\n"); }
}

fn tcpwire_run(fd: i32) {
    // Open AF_INET SOCK_STREAM + connect to 10.0.2.2:7777
    // (QEMU user-net's host gateway). The kernel TCP-over-NIC
    // stack handles ARP + SYN/SYN-ACK/ACK + ESTABLISHED.
    // SAFETY: Valid memory or trusted environment
    let s = unsafe { libc::socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 0) };
    if s < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"tcpwire: socket() failed\n"); }
        return;
    }
    let mut addr = [0u8; 16];
    let alen = make_sockaddr_in(&mut addr, 7778, 0x0A000202 /* 10.0.2.2 */);
    // SAFETY: Valid memory or trusted environment
    let r = unsafe {
        libc::connect(s, addr.as_ptr() as *const libc::sockaddr, alen)
    };
    if r != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_all(fd, b"tcpwire: connect() rc=");
            let mut buf = [0u8; 12];
            let st = u32_to_decimal(r as u32, &mut buf);
            write_all(fd, st);
            write_all(fd, b" (no host-side listener?)\n");
        }
        // SAFETY: Valid memory or trusted environment
        let _ = unsafe { libc::posix::close(s) };
        return;
    }
    // Send "ping\n" to confirm the data path works on the wire.
    // Don't recv — depends on host-side echo behaviour. The pcap
    // confirms the handshake + send completed.
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::send(s, b"ping\n".as_ptr() as *const _, 5, 0)
    };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(s) };
    // SAFETY: Valid memory or trusted environment
    unsafe {
        write_all(fd, b"tcpwire: connected + sent ");
        let mut nb = [0u8; 12];
        let st = u32_to_decimal(n as u32, &mut nb);
        write_all(fd, st);
        write_all(fd, b" bytes (10.0.2.2:7778)\n");
    }
}

fn pidtest_run(fd: i32) {
    // Read /proc/self/comm — should contain "shell\n" at boot
    // (set_proc_comm seeded by bare_main when the boot-init
    // spawns it).
    // SAFETY: Valid memory or trusted environment
    let pfd = unsafe {
        libc::posix_open(b"/proc/self/comm\0".as_ptr() as *const i8, 0, 0)
    };
    if pfd < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"pidtest: open(/proc/self/comm) failed\n"); }
        return;
    }
    let mut buf = [0u8; 64];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::posix::read(pfd, buf.as_mut_ptr() as *mut _, buf.len())
    };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(pfd) };
    if n <= 0 || !buf[..n as usize].starts_with(b"shell") {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"pidtest: /proc/self/comm != shell\n"); }
        return;
    }
    // PR_SET_NAME → "renamed" → /proc/self/comm reflects it.
    let mut newname = [0u8; 16];
    newname[..7].copy_from_slice(b"renamed");
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::prctl(15 /* PR_SET_NAME */, newname.as_ptr() as u64, 0) };
    // SAFETY: Valid memory or trusted environment
    let pfd = unsafe {
        libc::posix_open(b"/proc/self/comm\0".as_ptr() as *const i8, 0, 0)
    };
    let mut buf = [0u8; 64];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::posix::read(pfd, buf.as_mut_ptr() as *mut _, buf.len())
    };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(pfd) };
    if n <= 0 || !buf[..n as usize].starts_with(b"renamed") {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"pidtest: PR_SET_NAME didn't propagate\n"); }
        return;
    }
    // Restore comm so other tests aren't confused.
    let mut restore = [0u8; 16];
    restore[..5].copy_from_slice(b"shell");
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::prctl(15, restore.as_ptr() as u64, 0) };
    // /proc/self/maps — should have at least one line containing
    // [stack] or [heap] or [text].
    // SAFETY: Valid memory or trusted environment
    let pfd = unsafe {
        libc::posix_open(b"/proc/self/maps\0".as_ptr() as *const i8, 0, 0)
    };
    let mut mbuf = [0u8; 1024];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::posix::read(pfd, mbuf.as_mut_ptr() as *mut _, mbuf.len())
    };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(pfd) };
    if n <= 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"pidtest: empty /proc/self/maps\n"); }
        return;
    }
    // Search for at least one VMA bracket-label.
    let mbytes = &mbuf[..n as usize];
    let has_label = mbytes.windows(7).any(|w| w == b"[stack]")
        || mbytes.windows(6).any(|w| w == b"[heap]")
        || mbytes.windows(6).any(|w| w == b"[text]");
    if !has_label {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"pidtest: /proc/self/maps has no labelled VMA\n"); }
        return;
    }
    // /proc/self/cmdline — should be "shell\0" (boot-init seeded).
    // SAFETY: Valid memory or trusted environment
    let pfd = unsafe {
        libc::posix_open(b"/proc/self/cmdline\0".as_ptr() as *const i8, 0, 0)
    };
    let mut cbuf = [0u8; 64];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::posix::read(pfd, cbuf.as_mut_ptr() as *mut _, cbuf.len())
    };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(pfd) };
    if n != 6 || &cbuf[..6] != b"shell\0" {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"pidtest: /proc/self/cmdline != shell\\0\n"); }
        return;
    }
    // Read /proc/self/stat — should start with our pid.
    // SAFETY: Valid memory or trusted environment
    let pfd = unsafe {
        libc::posix_open(b"/proc/self/stat\0".as_ptr() as *const i8, 0, 0)
    };
    if pfd < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"pidtest: open(/proc/self/stat) failed\n"); }
        return;
    }
    let mut sbuf = [0u8; 256];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::posix::read(pfd, sbuf.as_mut_ptr() as *mut _, sbuf.len())
    };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(pfd) };
    if n <= 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"pidtest: empty /proc/self/stat\n"); }
        return;
    }
    // First field of stat is pid in ASCII.
    let mut pid_from_stat: u32 = 0;
    for i in 0..n as usize {
        let b = sbuf[i];
        if b == b' ' { break; }
        if (b as char).is_ascii_digit() {
            pid_from_stat = pid_from_stat * 10 + ((b - b'0') as u32);
        } else {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"pidtest: stat field 0 not numeric\n"); }
            return;
        }
    }
    // Also call getpid() and confirm equality.
    // SAFETY: Valid memory or trusted environment
    let our_pid = unsafe { libc::getpid() } as u32;
    if pid_from_stat != our_pid {
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_all(fd, b"pidtest: pid mismatch self=");
            let mut ab = [0u8; 12];
            let s = u32_to_decimal(our_pid, &mut ab);
            write_all(fd, s);
            write_all(fd, b" stat=");
            let mut bb = [0u8; 12];
            let s2 = u32_to_decimal(pid_from_stat, &mut bb);
            write_all(fd, s2);
            write_all(fd, NEWLINE);
        }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    unsafe {
        write_all(fd, b"pidtest: ok (/proc/self/stat pid=");
        let mut buf = [0u8; 12];
        let s = u32_to_decimal(our_pid, &mut buf);
        write_all(fd, s);
        write_all(fd, b" matches getpid())\n");
    }
}

fn flocktest_run(fd: i32) {
    // Two distinct fds against the same /tmp file (different
    // open() calls give different FdEntry but the same backing
    // memfile Arc — so the per-file lock state should be shared).
    let path = b"/tmp/flocktest\0";
    // SAFETY: Valid memory or trusted environment
    let fd1 = unsafe { libc::posix_open(path.as_ptr() as *const i8, 0o100 | 0o2, 0o600) };
    // SAFETY: Valid memory or trusted environment
    let fd2 = unsafe { libc::posix_open(path.as_ptr() as *const i8, 0o2, 0) };
    if fd1 < 0 || fd2 < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"flocktest: open failed\n"); }
        return;
    }
    // fd1: LOCK_EX (block until acquired). With no contention this
    // returns immediately.
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { libc::term::flock(fd1, 2 /* LOCK_EX */) };
    if r != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"flocktest: LOCK_EX(fd1) failed\n"); }
        return;
    }
    // fd2: LOCK_EX | LOCK_NB — should fail (held by fd1's task).
    // Note: same task holds both, so the kernel sees task already
    // owns the lock and returns success. That's the correct
    // semantic for flock — POSIX says reacquiring is OK.
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { libc::term::flock(fd2, 2 | 4 /* LOCK_EX|LOCK_NB */) };
    if r != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"flocktest: same-task re-EX should succeed\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { libc::term::flock(fd1, 8 /* LOCK_UN */) };
    if r != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"flocktest: LOCK_UN failed\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(fd1) };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(fd2) };
    // SAFETY: Valid memory or trusted environment
    unsafe { write_all(fd, b"flocktest: ok (LOCK_EX/LOCK_UN round-trip)\n"); }
}

fn mqtest_run(fd: i32) {
    let name = b"/mqtest\0";
    // SAFETY: Valid memory or trusted environment
    let q = unsafe {
        libc::ipc::mq_open(name.as_ptr() as *const i8, 0o100 /* O_CREAT */, 0o600, core::ptr::null())
    };
    if q < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"mqtest: mq_open failed\n"); }
        return;
    }
    let payload = b"hello mq";
    // SAFETY: Valid memory or trusted environment
    let r = unsafe {
        libc::ipc::mq_send(q, payload.as_ptr() as *const i8, payload.len(), 0)
    };
    if r != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"mqtest: mq_send failed\n"); }
        return;
    }
    let mut buf = [0u8; 64];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::ipc::mq_receive(q, buf.as_mut_ptr() as *mut i8, buf.len(), core::ptr::null_mut())
    };
    if n != payload.len() as isize || &buf[..n as usize] != payload {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"mqtest: mq_receive payload mismatch\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::ipc::mq_close(q) };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::ipc::mq_unlink(name.as_ptr() as *const i8) };
    // SAFETY: Valid memory or trusted environment
    unsafe { write_all(fd, b"mqtest: ok (mq_send/mq_receive round-trip)\n"); }
}

fn proctest_open_read(path: &[u8]) -> Option<usize> {
    // path includes the trailing NUL.
    // SAFETY: Valid memory or trusted environment
    let pfd = unsafe { libc::posix_open(path.as_ptr() as *const i8, 0, 0) };
    if pfd < 0 { return None; }
    let mut buf = [0u8; 256];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::posix::read(pfd, buf.as_mut_ptr() as *mut _, buf.len())
    };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(pfd) };
    if n <= 0 { None } else { Some(n as usize) }
}

fn proctest_run(fd: i32) {
    if proctest_open_read(b"/proc/cpuinfo\0").is_none() {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"proctest: cpuinfo failed\n"); }
        return;
    }
    if proctest_open_read(b"/proc/uptime\0").is_none() {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"proctest: uptime failed\n"); }
        return;
    }
    if proctest_open_read(b"/proc/version\0").is_none() {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"proctest: version failed\n"); }
        return;
    }
    if proctest_open_read(b"/proc/mounts\0").is_none() {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"proctest: mounts failed\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    unsafe { write_all(fd, b"proctest: ok (cpuinfo+uptime+version+mounts)\n"); }
}

fn udptest_run(fd: i32) {
    // Two UDP sockets on 127.0.0.1.
    // SAFETY: Valid memory or trusted environment
    let a = unsafe { libc::socket(2, 2 /* SOCK_DGRAM */, 0) };
    // SAFETY: Valid memory or trusted environment
    let b = unsafe { libc::socket(2, 2, 0) };
    if a < 0 || b < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"udptest: socket() failed\n"); }
        return;
    }
    let mut ab = [0u8; 16];
    let mut bb = [0u8; 16];
    let alen = make_sockaddr_in(&mut ab, 9000, 0x7F000001);
    let blen = make_sockaddr_in(&mut bb, 9001, 0x7F000001);
    // SAFETY: Valid memory or trusted environment
    let r1 = unsafe { libc::bind(a, ab.as_ptr() as *const _, alen) };
    // SAFETY: Valid memory or trusted environment
    let r2 = unsafe { libc::bind(b, bb.as_ptr() as *const _, blen) };
    if r1 != 0 || r2 != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"udptest: bind() failed\n"); }
        return;
    }
    // a → b
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::sendto(
            a,
            b"ping".as_ptr() as *const _,
            4, 0,
            bb.as_ptr() as *const _,
            blen,
        )
    };
    if n != 4 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"udptest: sendto != 4\n"); }
        return;
    }
    // b reads.
    let mut rbuf = [0u8; 16];
    let mut peer = [0u8; 16];
    let mut peerlen: u32 = 16;
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::recvfrom(
            b,
            rbuf.as_mut_ptr() as *mut _,
            rbuf.len(), 0,
            peer.as_mut_ptr() as *mut _,
            &mut peerlen as *mut u32,
        )
    };
    if n != 4 || &rbuf[..4] != b"ping" {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"udptest: recvfrom payload != ping\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(a) };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(b) };
    // SAFETY: Valid memory or trusted environment
    unsafe { write_all(fd, b"udptest: ok (UDP loopback ping)\n"); }
}

fn entropytest_run(fd: i32) {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    // narf_user_runtime exposes getrandom directly; libc::getrandom
    // is reachable via the random module too.
    // SAFETY: Valid memory or trusted environment
    let n1 = unsafe {
        libc::random::getrandom(a.as_mut_ptr() as *mut _, 32, 0)
    };
    // SAFETY: Valid memory or trusted environment
    let n2 = unsafe {
        libc::random::getrandom(b.as_mut_ptr() as *mut _, 32, 0)
    };
    if n1 != 32 || n2 != 32 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"entropytest: getrandom short\n"); }
        return;
    }
    let all_zero = a.iter().all(|&x| x == 0);
    if all_zero {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"entropytest: 32 bytes all zero (stuck PRNG)\n"); }
        return;
    }
    if a == b {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"entropytest: two 32-byte draws equal (broken PRNG)\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    unsafe { write_all(fd, b"entropytest: ok (32B distinct + non-zero)\n"); }
}

// Globals for shmtest: a sem_t shared between two threads + the
// shm-open path used by both.
static mut SHMTEST_SEM: libc::ipc::sem_t = libc::ipc::sem_t { _opaque: [0; 32] };
static SHMTEST_RESULT: AtomicU32 = AtomicU32::new(0);
const SHMTEST_NAME: &[u8] = b"/shmtest\0";
const SHMTEST_PAYLOAD: &[u8] = b"hello shm";

extern "C" fn shmtest_consumer(_arg: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
    use core::sync::atomic::Ordering;
    // Wait for the producer to publish.
    // SAFETY: Valid memory or trusted environment
    unsafe { libc::ipc::sem_wait(&raw mut SHMTEST_SEM); }
    // Open the same shm by name + read.
    // SAFETY: Valid memory or trusted environment
    let fd = unsafe {
        libc::ipc::shm_open(SHMTEST_NAME.as_ptr() as *const i8, 0 /* O_RDONLY */, 0)
    };
    if fd < 0 {
        SHMTEST_RESULT.store(0xE1, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    let mut buf = [0u8; 32];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::posix::read(fd, buf.as_mut_ptr() as *mut _, SHMTEST_PAYLOAD.len())
    };
    if n != SHMTEST_PAYLOAD.len() as isize
        || &buf[..SHMTEST_PAYLOAD.len()] != SHMTEST_PAYLOAD
    {
        SHMTEST_RESULT.store(0xE2, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(fd) };
    SHMTEST_RESULT.store(1, Ordering::SeqCst);
    core::ptr::null_mut()
}

fn shmtest_run(fd: i32) {
    use core::sync::atomic::Ordering;
    SHMTEST_RESULT.store(0, Ordering::SeqCst);
    // SAFETY: Valid memory or trusted environment
    unsafe { let _ = libc::ipc::sem_init(&raw mut SHMTEST_SEM, 0, 0); }
    // Producer: shm_open + write payload, then sem_post.
    // SAFETY: Valid memory or trusted environment
    let pfd = unsafe {
        libc::ipc::shm_open(
            SHMTEST_NAME.as_ptr() as *const i8,
            0o100 | 0o2 /* O_CREAT | O_RDWR */,
            0o600,
        )
    };
    if pfd < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"shmtest: shm_open(producer) failed\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::posix::write(pfd, SHMTEST_PAYLOAD.as_ptr() as *const _, SHMTEST_PAYLOAD.len())
    };
    if n != SHMTEST_PAYLOAD.len() as isize {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"shmtest: write(producer) short\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(pfd) };
    // Spawn consumer + signal it.
    let mut tid: u64 = 0;
    let attr = core::ptr::null::<libc::pthread_attr_t>();
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe {
        libc::pthread_create(&mut tid as *mut u64, attr, shmtest_consumer, core::ptr::null_mut())
    };
    // SAFETY: Valid memory or trusted environment
    unsafe { libc::ipc::sem_post(&raw mut SHMTEST_SEM); }
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::pthread_join(tid, core::ptr::null_mut()) };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::ipc::shm_unlink(SHMTEST_NAME.as_ptr() as *const i8) };
    let r = SHMTEST_RESULT.load(Ordering::SeqCst);
    if r == 1 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"shmtest: ok (shm_open+sem ping->pong)\n"); }
    } else {
        let mut buf = [0u8; 12];
        let s = u32_to_decimal(r, &mut buf);
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_all(fd, b"shmtest: failed stage=0x");
            write_all(fd, s);
            write_all(fd, NEWLINE);
        }
    }
}

// Build a sockaddr_in (16 bytes): family u16 + port u16 BE +
// in_addr u32 BE + 8 bytes zero. Returns total length (= 16).
fn make_sockaddr_in(buf: &mut [u8; 16], port: u16, ip: u32) -> u32 {
    // sa_family = AF_INET = 2 (LE u16)
    buf[0] = 2; buf[1] = 0;
    // port (BE)
    let pb = port.to_be_bytes();
    buf[2] = pb[0]; buf[3] = pb[1];
    // ip (BE)
    let ib = ip.to_be_bytes();
    buf[4] = ib[0]; buf[5] = ib[1]; buf[6] = ib[2]; buf[7] = ib[3];
    for i in 8..16 { buf[i] = 0; }
    16
}

static TCPTEST_LISTENING: AtomicU32 = AtomicU32::new(0);
static TCPTEST_RESULT: AtomicU32 = AtomicU32::new(0);

extern "C" fn tcptest_listener(_arg: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
    use core::sync::atomic::Ordering;
    // SAFETY: Valid memory or trusted environment
    let lfd = unsafe { libc::socket(2 /* AF_INET */, 1 /* SOCK_STREAM */, 0) };
    if lfd < 0 {
        TCPTEST_RESULT.store(0xE1, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    let mut addr_buf = [0u8; 16];
    let alen = make_sockaddr_in(&mut addr_buf, 8000, 0x7F000001 /* 127.0.0.1 */);
    // SAFETY: Valid memory or trusted environment
    let r = unsafe {
        libc::bind(lfd, addr_buf.as_ptr() as *const libc::sockaddr, alen)
    };
    if r < 0 { TCPTEST_RESULT.store(0xE2, Ordering::SeqCst); return core::ptr::null_mut(); }
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { libc::listen(lfd, 4) };
    if r < 0 { TCPTEST_RESULT.store(0xE3, Ordering::SeqCst); return core::ptr::null_mut(); }
    TCPTEST_LISTENING.store(1, Ordering::SeqCst);
    // SAFETY: Valid memory or trusted environment
    let cfd = unsafe { libc::accept(lfd, core::ptr::null_mut(), core::ptr::null_mut()) };
    if cfd < 0 { TCPTEST_RESULT.store(0xE4, Ordering::SeqCst); return core::ptr::null_mut(); }
    let mut rbuf = [0u8; 16];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::recv(cfd, rbuf.as_mut_ptr() as *mut core::ffi::c_void, rbuf.len(), 0)
    };
    if n != 4 || &rbuf[..4] != b"ping" {
        TCPTEST_RESULT.store(0xE5, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::send(cfd, b"pong".as_ptr() as *const core::ffi::c_void, 4, 0)
    };
    if n != 4 { TCPTEST_RESULT.store(0xE6, Ordering::SeqCst); return core::ptr::null_mut(); }
    TCPTEST_RESULT.store(1, Ordering::SeqCst);
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(lfd) };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(cfd) };
    core::ptr::null_mut()
}

fn tcptest_run(fd: i32) {
    use core::sync::atomic::Ordering;
    TCPTEST_LISTENING.store(0, Ordering::SeqCst);
    TCPTEST_RESULT.store(0, Ordering::SeqCst);
    let mut tid: u64 = 0;
    let attr = core::ptr::null::<libc::pthread_attr_t>();
    // SAFETY: Valid memory or trusted environment
    let rc = unsafe {
        libc::pthread_create(&mut tid as *mut u64, attr, tcptest_listener, core::ptr::null_mut())
    };
    if rc != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"tcptest: pthread_create failed\n"); }
        return;
    }
    while TCPTEST_LISTENING.load(Ordering::SeqCst) == 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { libc::usleep(1000); }
    }
    // SAFETY: Valid memory or trusted environment
    let cfd = unsafe { libc::socket(2, 1, 0) };
    if cfd < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"tcptest: parent socket() failed\n"); }
        return;
    }
    let mut addr_buf = [0u8; 16];
    let alen = make_sockaddr_in(&mut addr_buf, 8000, 0x7F000001);
    // SAFETY: Valid memory or trusted environment
    let r = unsafe {
        libc::connect(cfd, addr_buf.as_ptr() as *const libc::sockaddr, alen)
    };
    if r < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"tcptest: parent connect() failed\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::send(cfd, b"ping".as_ptr() as *const core::ffi::c_void, 4, 0)
    };
    if n != 4 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"tcptest: parent send(ping) short\n"); }
        return;
    }
    let mut rbuf = [0u8; 16];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::recv(cfd, rbuf.as_mut_ptr() as *mut core::ffi::c_void, rbuf.len(), 0)
    };
    if n != 4 || &rbuf[..4] != b"pong" {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"tcptest: parent recv != pong\n"); }
        return;
    }
    // EOF: the listener closes its end after "pong", so a second
    // recv must terminate with 0 (close-delimited read). Regression
    // for #1936: libc recvfrom used to loop forever on a 0 return,
    // so this recv never came back.
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::recv(cfd, rbuf.as_mut_ptr() as *mut core::ffi::c_void, rbuf.len(), 0)
    };
    if n != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"tcptest: parent recv after peer close != 0 (EOF)\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::pthread_join(tid, core::ptr::null_mut()) };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(cfd) };
    let result = TCPTEST_RESULT.load(Ordering::SeqCst);
    if result == 1 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"tcptest: ok (ping<->pong + EOF over 127.0.0.1:8000)\n"); }
    } else {
        let mut buf = [0u8; 12];
        let s = u32_to_decimal(result, &mut buf);
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_all(fd, b"tcptest: failed listener-stage=0x");
            write_all(fd, s);
            write_all(fd, NEWLINE);
        }
    }
}

extern "C" fn socktest_listener(_arg: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
    use core::sync::atomic::Ordering;
    // SAFETY: Valid memory or trusted environment
    let lfd = unsafe { libc::socket(1 /* AF_UNIX */, 1 /* SOCK_STREAM */, 0) };
    if lfd < 0 {
        SOCKTEST_RESULT.store(0xE1, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    let mut addr_buf = [0u8; 110];
    let alen = make_sockaddr_un(&mut addr_buf, SOCKTEST_PATH);
    // SAFETY: Valid memory or trusted environment
    let r = unsafe {
        libc::bind(lfd, addr_buf.as_ptr() as *const libc::sockaddr, alen)
    };
    if r < 0 {
        SOCKTEST_RESULT.store(0xE2, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    // SAFETY: Valid memory or trusted environment
    let r = unsafe { libc::listen(lfd, 4) };
    if r < 0 {
        SOCKTEST_RESULT.store(0xE3, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    SOCKTEST_LISTENING.store(1, Ordering::SeqCst);
    // SAFETY: Valid memory or trusted environment
    let cfd = unsafe {
        libc::accept(lfd, core::ptr::null_mut(), core::ptr::null_mut())
    };
    if cfd < 0 {
        SOCKTEST_RESULT.store(0xE4, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    // Read "ping" (4 bytes).
    let mut rbuf = [0u8; 16];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::recv(cfd, rbuf.as_mut_ptr() as *mut core::ffi::c_void, rbuf.len(), 0)
    };
    if n != 4 || &rbuf[..4] != b"ping" {
        SOCKTEST_RESULT.store(0xE5, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    // Write "pong".
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::send(cfd, b"pong".as_ptr() as *const core::ffi::c_void, 4, 0)
    };
    if n != 4 {
        SOCKTEST_RESULT.store(0xE6, Ordering::SeqCst);
        return core::ptr::null_mut();
    }
    SOCKTEST_RESULT.store(1, Ordering::SeqCst);
    // Release the listener path so subsequent runs can re-bind.
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(lfd) };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(cfd) };
    core::ptr::null_mut()
}

static SOCKTEST_LISTENING: AtomicU32 = AtomicU32::new(0);
static SOCKTEST_RESULT: AtomicU32 = AtomicU32::new(0);

fn socktest_run(fd: i32) {
    use core::sync::atomic::Ordering;
    SOCKTEST_LISTENING.store(0, Ordering::SeqCst);
    SOCKTEST_RESULT.store(0, Ordering::SeqCst);
    // #1947: accept() on a bad fd must fail promptly (-EBADF). The
    // old libc accept looped on ANY negative return, so this call
    // spun forever instead of reporting the error.
    // SAFETY: Valid memory or trusted environment
    let bad = unsafe { libc::accept(-1, core::ptr::null_mut(), core::ptr::null_mut()) };
    if bad >= 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"socktest: accept(-1) unexpectedly succeeded\n"); }
        return;
    }
    // Spawn the listener thread.
    let mut tid: u64 = 0;
    let attr = core::ptr::null::<libc::pthread_attr_t>();
    // SAFETY: Valid memory or trusted environment
    let rc = unsafe {
        libc::pthread_create(
            &mut tid as *mut u64,
            attr,
            socktest_listener,
            core::ptr::null_mut(),
        )
    };
    if rc != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"socktest: pthread_create failed\n"); }
        return;
    }
    // Spin until the listener says it's bound + listening. The
    // 1-CPU executor gives the listener a slice every time we
    // yield (sleep with non-zero ns triggers the scheduler's
    // park-and-repoll path; sleep(0) is a fast no-op kernel-side
    // and would never yield).
    while SOCKTEST_LISTENING.load(Ordering::SeqCst) == 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { libc::usleep(1000); } // 1 ms
    }
    // Parent: connect, write ping, read pong.
    // SAFETY: Valid memory or trusted environment
    let cfd = unsafe { libc::socket(1, 1, 0) };
    if cfd < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"socktest: parent socket() failed\n"); }
        return;
    }
    let mut addr_buf = [0u8; 110];
    let alen = make_sockaddr_un(&mut addr_buf, SOCKTEST_PATH);
    // SAFETY: Valid memory or trusted environment
    let r = unsafe {
        libc::connect(cfd, addr_buf.as_ptr() as *const libc::sockaddr, alen)
    };
    if r < 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"socktest: parent connect() failed\n"); }
        return;
    }
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::send(cfd, b"ping".as_ptr() as *const core::ffi::c_void, 4, 0)
    };
    if n != 4 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"socktest: parent send(ping) short\n"); }
        return;
    }
    let mut rbuf = [0u8; 16];
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::recv(cfd, rbuf.as_mut_ptr() as *mut core::ffi::c_void, rbuf.len(), 0)
    };
    if n != 4 || &rbuf[..4] != b"pong" {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"socktest: parent recv != pong\n"); }
        return;
    }
    // EOF: the listener closes its end after "pong", so a second
    // recv must terminate with 0 (close-delimited read) on the
    // AF_UNIX ring path too. Regression for #1936.
    // SAFETY: Valid memory or trusted environment
    let n = unsafe {
        libc::recv(cfd, rbuf.as_mut_ptr() as *mut core::ffi::c_void, rbuf.len(), 0)
    };
    if n != 0 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"socktest: parent recv after peer close != 0 (EOF)\n"); }
        return;
    }
    // Join the listener.
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::pthread_join(tid, core::ptr::null_mut()) };
    // SAFETY: Valid memory or trusted environment
    let _ = unsafe { libc::posix::close(cfd) };
    let result = SOCKTEST_RESULT.load(Ordering::SeqCst);
    if result == 1 {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"socktest: ok (ping<->pong + EOF over AF_UNIX)\n"); }
    } else {
        let mut buf = [0u8; 12];
        let s = u32_to_decimal(result, &mut buf);
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_all(fd, b"socktest: failed listener-stage=0x");
            write_all(fd, s);
            write_all(fd, NEWLINE);
        }
    }
}

/// Shared counter the `threads` smoke command increments from
/// every worker thread.
static COUNTER: AtomicU32 = AtomicU32::new(0);

const PROMPT: &[u8] = b"narf> ";
const NEWLINE: &[u8] = b"\n";

/// Maximum line length. Bounded to keep the buffer on the stack
/// (we have no heap in this binary) and bounded small to keep the
/// shell from consuming the keystroke ring on a stuck user.
const LINE_BUF: usize = 256;

/// Resolve the console fd. Tries `/dev/console`, then `/dev/tty`
/// as a fallback. Returns `-1` if neither exists.
unsafe fn open_console() -> i32 {
    for path in [b"/dev/console\0".as_ptr(), b"/dev/tty\0".as_ptr()] {
        // SAFETY: Valid memory or trusted environment
        let fd = unsafe { libc::posix_open(path as *const i8, libc::O_RDWR, 0) };
        if fd >= 0 {
            return fd;
        }
    }
    -1
}

/// Block-style write of `bytes` to `fd`, looping until everything is out.
/// Short writes are normal — the console fd's underlying `write` returns
/// the number of bytes the FileOps consumed.
unsafe fn write_all(fd: i32, bytes: &[u8]) {
    let mut written = 0usize;
    while written < bytes.len() {
        // SAFETY: Valid memory or trusted environment
        let n = unsafe {
            libc::posix_write(
                fd,
                bytes.as_ptr().add(written) as *const _,
                bytes.len() - written,
            )
        };
        if n <= 0 {
            return;
        }
        written += n as usize;
    }
}

/// Cooperative blocking read: poll the console fd, sleeping briefly
/// when empty so we don't hot-spin against the input ring. Returns
/// the byte read, or `None` on EOF / error.
unsafe fn read_byte(fd: i32) -> Option<u8> {
    let mut buf = [0u8; 1];
    loop {
        // SAFETY: Valid memory or trusted environment
        let n = unsafe { libc::posix_read(fd, buf.as_mut_ptr() as *mut _, 1) };
        if n == 1 {
            return Some(buf[0]);
        }
        if n < 0 {
            return None;
        }
        // n == 0 → no input queued. Yield via a short sleep so
        // other tasks (the keyboard pump, the scheduler tick) get
        // CPU. `libc::sleep(0)` is a no-op (sys_sleep early-returns
        // on ns==0), which would hot-spin posix_read and burn the
        // kernel heap inside whatever per-read allocation devfs
        // does. usleep(10_000) = 10 ms gives a reasonable typing
        // latency while letting the executor round-robin other
        // tasks, including init's deadline-park sleep.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            libc::usleep(10_000);
        }
    }
}

/// Strip leading whitespace + return the (command, rest) split.
fn split_first<'a>(line: &'a [u8]) -> (&'a [u8], &'a [u8]) {
    let start = line.iter().position(|&b| b != b' ').unwrap_or(line.len());
    let line = &line[start..];
    match line.iter().position(|&b| b == b' ') {
        Some(i) => (&line[..i], skip_ws(&line[i..])),
        None => (line, &[]),
    }
}

fn skip_ws(s: &[u8]) -> &[u8] {
    let i = s.iter().position(|&b| b != b' ').unwrap_or(s.len());
    &s[i..]
}

unsafe fn dispatch_line(fd: i32, line: &[u8]) -> bool {
    let (cmd, rest) = split_first(line);
    if cmd.is_empty() {
        return true;
    }
    if cmd == b"help" {
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_all(
                fd,
                b"commands:\n  \
                  basic: help echo uname pid pwd cd whoami hostname clear date env getenv\n  \
                  fs:    cat ls stat head wc mkdir rmdir rm mv touch\n  \
                  proc:  sleep kill true false exec exit\n  \
                  smoke: termtest condwait polltest tcpwire pidtest flocktest mqtest\n         \
                         proctest udptest entropytest shmtest tcptest socktest threads raise\n",
            );
        }
    } else if cmd == b"pwd" {
        // pwd — print the current working directory. POSIX `getcwd`
        // surfaces -1/NULL on overflow; we cap at 1 KiB which is more
        // than enough for the shell's depth budget.
        let mut buf = [0u8; 1024];
        // SAFETY: Valid memory or trusted environment
        let p = unsafe { libc::getcwd(buf.as_mut_ptr(), buf.len()) };
        if p.is_null() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"pwd: failed\n"); }
        } else {
            let mut n = 0usize;
            while n < buf.len() && buf[n] != 0 {
                n += 1;
            }
            // SAFETY: Valid memory or trusted environment
            unsafe {
                write_all(fd, &buf[..n]);
                write_all(fd, NEWLINE);
            }
        }
    } else if cmd == b"cd" {
        // cd <path> — chdir; bare `cd` is rejected (no $HOME shim).
        let path = trim_arg(rest);
        if path.is_empty() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"cd: missing path\n"); }
        } else {
            let mut pbuf = [0u8; 256];
            if path.len() + 1 >= pbuf.len() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"cd: path too long\n"); }
            } else {
                pbuf[..path.len()].copy_from_slice(path);
                // SAFETY: Valid memory or trusted environment
                let r = unsafe { libc::chdir(pbuf.as_ptr()) };
                if r != 0 {
                    // SAFETY: Valid memory or trusted environment
                    unsafe { write_all(fd, b"cd: failed\n"); }
                }
            }
        }
    } else if cmd == b"whoami" {
        // whoami — print the numeric uid. /etc/passwd lookup will land
        // alongside the account/ getpwuid wiring; for now show the
        // value getuid returns.
        // SAFETY: Valid memory or trusted environment
        let uid = unsafe { libc::getuid() } as u32;
        let mut buf = [0u8; 12];
        let s = u32_to_decimal(uid, &mut buf);
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_all(fd, b"uid=");
            write_all(fd, s);
            write_all(fd, NEWLINE);
        }
    } else if cmd == b"hostname" {
        // hostname        — read.
        // hostname <name> — write (sethostname).
        let arg = trim_arg(rest);
        if arg.is_empty() {
            let mut buf = [0u8; 256];
            // SAFETY: Valid memory or trusted environment
            let r = unsafe {
                libc::gethostname(buf.as_mut_ptr() as *mut i8, buf.len())
            };
            if r != 0 {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"hostname: gethostname failed\n"); }
            } else {
                let mut n = 0usize;
                while n < buf.len() && buf[n] != 0 {
                    n += 1;
                }
                // SAFETY: Valid memory or trusted environment
                unsafe {
                    write_all(fd, &buf[..n]);
                    write_all(fd, NEWLINE);
                }
            }
        } else if arg.len() > 64 {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"hostname: name too long (max 64)\n"); }
        } else {
            // SAFETY: Valid memory or trusted environment
            let r = unsafe {
                libc::sethostname(arg.as_ptr() as *const i8, arg.len())
            };
            if r != 0 {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"hostname: sethostname failed\n"); }
            }
        }
    } else if cmd == b"clear" {
        // clear — ANSI CSI 2J (erase entire screen) + CSI H (cursor home).
        // The console driver honours both sequences; falls back gracefully
        // on terminals that don't.
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"\x1b[2J\x1b[H"); }
    } else if cmd == b"true" {
        // true — POSIX no-op succeeds. Useful as a `false ;` placeholder
        // and to validate the dispatcher with a zero-arg builtin.
    } else if cmd == b"false" {
        // false — POSIX no-op fails. Surface the failure via a stderr-ish
        // marker so test scripts can grep it.
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"(false)\n"); }
    } else if cmd == b"sleep" {
        // sleep <secs> — block for N seconds via libc::sleep, which
        // routes to sys_sleep. Capped at 60 s so a typo doesn't wedge
        // the shell.
        let s = skip_ws(rest);
        let mut secs: u32 = 0;
        for &b in s.iter() {
            if (b as char).is_ascii_digit() {
                secs = secs.saturating_mul(10) + ((b - b'0') as u32);
            } else {
                break;
            }
        }
        if secs == 0 {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"sleep: positive seconds required\n"); }
        } else if secs > 60 {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"sleep: clamped to 60s\n"); }
            // SAFETY: Valid memory or trusted environment
            let _ = unsafe { libc::sleep(60) };
        } else {
            // SAFETY: Valid memory or trusted environment
            let _ = unsafe { libc::sleep(secs) };
        }
    } else if cmd == b"date" {
        // date — print the wall clock in `YYYY-MM-DD HH:MM:SS` UTC.
        // Uses clock_gettime(CLOCK_REALTIME) → gmtime_r → manual format
        // so we don't depend on strftime locale state.
        let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: Valid memory or trusted environment
        let r = unsafe { libc::clock_gettime(0, &mut ts) };
        if r != 0 {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"date: clock_gettime failed\n"); }
        } else {
            let mut t = libc::tm::default();
            // SAFETY: Valid memory or trusted environment
            let _ = unsafe { libc::gmtime_r(&ts.tv_sec, &mut t) };
            // YYYY-MM-DD HH:MM:SS\n
            let mut buf = [0u8; 24];
            let year = (t.tm_year as i64) + 1900;
            let mon = (t.tm_mon as i64) + 1;
            let mday = t.tm_mday as i64;
            let hour = t.tm_hour as i64;
            let min = t.tm_min as i64;
            let sec = t.tm_sec as i64;
            fn fill4(buf: &mut [u8], pos: usize, mut v: i64) {
                for i in (0..4).rev() {
                    buf[pos + i] = b'0' + (v % 10) as u8;
                    v /= 10;
                }
            }
            fn fill2(buf: &mut [u8], pos: usize, mut v: i64) {
                for i in (0..2).rev() {
                    buf[pos + i] = b'0' + (v % 10) as u8;
                    v /= 10;
                }
            }
            fill4(&mut buf, 0, year);
            buf[4] = b'-';
            fill2(&mut buf, 5, mon);
            buf[7] = b'-';
            fill2(&mut buf, 8, mday);
            buf[10] = b' ';
            fill2(&mut buf, 11, hour);
            buf[13] = b':';
            fill2(&mut buf, 14, min);
            buf[16] = b':';
            fill2(&mut buf, 17, sec);
            buf[19] = b'\n';
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, &buf[..20]); }
        }
    } else if cmd == b"env" {
        // env — walk the global environ table and print one entry per
        // line. NUL-terminated C strings; we measure each in place.
        // SAFETY: Valid memory or trusted environment
        let envp = unsafe { libc::ENVIRON };
        if envp.is_null() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"(no environ)\n"); }
        } else {
            let mut i = 0isize;
            loop {
                // SAFETY: Valid memory or trusted environment
                let entry = unsafe { *envp.offset(i) };
                if entry.is_null() {
                    break;
                }
                // Find the NUL.
                let mut n = 0usize;
                // SAFETY: Valid memory or trusted environment
                while n < 4096 && unsafe { *entry.add(n) } != 0 {
                    n += 1;
                }
                // SAFETY: Valid memory or trusted environment
                let bytes = unsafe { core::slice::from_raw_parts(entry, n) };
                // SAFETY: Valid memory or trusted environment
                unsafe {
                    write_all(fd, bytes);
                    write_all(fd, NEWLINE);
                }
                i += 1;
            }
        }
    } else if cmd == b"getenv" {
        // getenv KEY — print the value of an env var, or "(unset)".
        let key = trim_arg(rest);
        if key.is_empty() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"getenv: missing key\n"); }
        } else {
            // SAFETY: Valid memory or trusted environment
            let v = unsafe { libc::getenv(key.as_ptr(), key.len()) };
            if v.is_null() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"(unset)\n"); }
            } else {
                let mut n = 0usize;
                // SAFETY: Valid memory or trusted environment
                while n < 4096 && unsafe { *v.add(n) } != 0 {
                    n += 1;
                }
                // SAFETY: Valid memory or trusted environment
                let bytes = unsafe { core::slice::from_raw_parts(v, n) };
                // SAFETY: Valid memory or trusted environment
                unsafe {
                    write_all(fd, bytes);
                    write_all(fd, NEWLINE);
                }
            }
        }
    } else if cmd == b"mkdir" {
        let path = trim_arg(rest);
        if path.is_empty() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"mkdir: missing path\n"); }
        } else {
            let mut pbuf = [0u8; 256];
            if path.len() + 1 >= pbuf.len() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"mkdir: path too long\n"); }
            } else {
                pbuf[..path.len()].copy_from_slice(path);
                // SAFETY: Valid memory or trusted environment
                let r = unsafe {
                    libc::posix_mkdir(pbuf.as_ptr() as *const i8, 0o755)
                };
                if r != 0 {
                    // SAFETY: Valid memory or trusted environment
                    unsafe { write_all(fd, b"mkdir: failed\n"); }
                }
            }
        }
    } else if cmd == b"rmdir" {
        let path = trim_arg(rest);
        if path.is_empty() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"rmdir: missing path\n"); }
        } else {
            let mut pbuf = [0u8; 256];
            if path.len() + 1 >= pbuf.len() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"rmdir: path too long\n"); }
            } else {
                pbuf[..path.len()].copy_from_slice(path);
                // SAFETY: Valid memory or trusted environment
                let r = unsafe { libc::posix_rmdir(pbuf.as_ptr() as *const i8) };
                if r != 0 {
                    // SAFETY: Valid memory or trusted environment
                    unsafe { write_all(fd, b"rmdir: failed\n"); }
                }
            }
        }
    } else if cmd == b"rm" {
        // rm <path> — unlink a single file. No recursion (no -r),
        // no -f. Matches the minimalist shell aesthetic.
        let path = trim_arg(rest);
        if path.is_empty() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"rm: missing path\n"); }
        } else {
            let mut pbuf = [0u8; 256];
            if path.len() + 1 >= pbuf.len() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"rm: path too long\n"); }
            } else {
                pbuf[..path.len()].copy_from_slice(path);
                // SAFETY: Valid memory or trusted environment
                let r = unsafe { libc::posix_unlink(pbuf.as_ptr() as *const i8) };
                if r != 0 {
                    // SAFETY: Valid memory or trusted environment
                    unsafe { write_all(fd, b"rm: failed\n"); }
                }
            }
        }
    } else if cmd == b"mv" {
        // mv <from> <to> — rename a file. Splits `rest` on the first
        // run of whitespace; both halves must be non-empty.
        let s = skip_ws(rest);
        let (from, after) = split_first(s);
        let to = trim_arg(after);
        if from.is_empty() || to.is_empty() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"mv: usage: mv <from> <to>\n"); }
        } else if from.len() + 1 >= 256 || to.len() + 1 >= 256 {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"mv: path too long\n"); }
        } else {
            let mut fbuf = [0u8; 256];
            let mut tbuf = [0u8; 256];
            fbuf[..from.len()].copy_from_slice(from);
            tbuf[..to.len()].copy_from_slice(to);
            // SAFETY: Valid memory or trusted environment
            let r = unsafe {
                libc::posix_rename(
                    fbuf.as_ptr() as *const i8,
                    tbuf.as_ptr() as *const i8,
                )
            };
            if r != 0 {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"mv: failed\n"); }
            }
        }
    } else if cmd == b"touch" {
        // touch <path> — open(O_CREAT|O_WRONLY); close. Doesn't update
        // mtime on an existing file (the kernel's utimes is a stub).
        let path = trim_arg(rest);
        if path.is_empty() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"touch: missing path\n"); }
        } else {
            let mut pbuf = [0u8; 256];
            if path.len() + 1 >= pbuf.len() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"touch: path too long\n"); }
            } else {
                pbuf[..path.len()].copy_from_slice(path);
                // SAFETY: Valid memory or trusted environment
                let r = unsafe {
                    libc::posix_open(
                        pbuf.as_ptr() as *const i8,
                        libc::O_WRONLY | libc::O_CREAT,
                        0o644,
                    )
                };
                if r < 0 {
                    // SAFETY: Valid memory or trusted environment
                    unsafe { write_all(fd, b"touch: open failed\n"); }
                } else {
                    // SAFETY: Valid memory or trusted environment
                    unsafe { libc::posix_close(r); }
                }
            }
        }
    } else if cmd == b"stat" {
        // stat <path> — print size + mode + file kind. We don't pull in
        // a printf, so emit each field on its own line.
        let path = trim_arg(rest);
        if path.is_empty() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"stat: missing path\n"); }
        } else {
            let mut pbuf = [0u8; 256];
            if path.len() + 1 >= pbuf.len() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"stat: path too long\n"); }
            } else {
                pbuf[..path.len()].copy_from_slice(path);
                let mut st = libc::StatBuf::default();
                // SAFETY: Valid memory or trusted environment
                let r = unsafe { libc::stat(pbuf.as_ptr(), &mut st) };
                if r != 0 {
                    // SAFETY: Valid memory or trusted environment
                    unsafe { write_all(fd, b"stat: failed\n"); }
                } else {
                    let kind: &[u8] =
                        if (st.mode & libc::S_IFMT) == libc::S_IFDIR { b"dir" }
                        else if (st.mode & libc::S_IFMT) == libc::S_IFREG { b"file" }
                        else if (st.mode & libc::S_IFMT) == libc::S_IFLNK { b"symlink" }
                        else { b"special" };
                    let mut buf = [0u8; 24];
                    let sz_s = u64_to_decimal(st.size, &mut buf);
                    // SAFETY: Valid memory or trusted environment
                    unsafe {
                        write_all(fd, b"kind=");
                        write_all(fd, kind);
                        write_all(fd, b" size=");
                        write_all(fd, sz_s);
                        write_all(fd, NEWLINE);
                    }
                    let mut mbuf = [0u8; 12];
                    let m_s = u32_to_octal(st.mode & 0o777, &mut mbuf);
                    // SAFETY: Valid memory or trusted environment
                    unsafe {
                        write_all(fd, b"mode=0");
                        write_all(fd, m_s);
                        write_all(fd, NEWLINE);
                    }
                }
            }
        }
    } else if cmd == b"wc" {
        // wc <path> — count bytes + lines + words. Whitespace-delimited
        // words; treats consecutive WS as one separator.
        let path = trim_arg(rest);
        if path.is_empty() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"wc: missing path\n"); }
        } else {
            let mut pbuf = [0u8; 256];
            if path.len() + 1 >= pbuf.len() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"wc: path too long\n"); }
            } else {
                pbuf[..path.len()].copy_from_slice(path);
                // SAFETY: Valid memory or trusted environment
                let in_fd = unsafe {
                    libc::posix_open(pbuf.as_ptr() as *const i8, libc::O_RDONLY, 0)
                };
                if in_fd < 0 {
                    // SAFETY: Valid memory or trusted environment
                    unsafe { write_all(fd, b"wc: open failed\n"); }
                } else {
                    let mut bytes: u64 = 0;
                    let mut lines: u64 = 0;
                    let mut words: u64 = 0;
                    let mut in_word = false;
                    let mut buf = [0u8; 4096];
                    loop {
                        // SAFETY: Valid memory or trusted environment
                        let n = unsafe {
                            libc::posix_read(in_fd, buf.as_mut_ptr() as *mut _, buf.len())
                        };
                        if n <= 0 {
                            break;
                        }
                        bytes += n as u64;
                        for i in 0..n as usize {
                            let b = buf[i];
                            if b == b'\n' {
                                lines += 1;
                            }
                            let ws = b == b' ' || b == b'\t' || b == b'\n' || b == b'\r';
                            if !ws && !in_word {
                                in_word = true;
                                words += 1;
                            } else if ws {
                                in_word = false;
                            }
                        }
                    }
                    // SAFETY: Valid memory or trusted environment
                    unsafe { libc::posix_close(in_fd); }
                    let mut lbuf = [0u8; 24];
                    let l_s = u64_to_decimal(lines, &mut lbuf);
                    let mut wbuf = [0u8; 24];
                    let w_s = u64_to_decimal(words, &mut wbuf);
                    let mut bbuf = [0u8; 24];
                    let b_s = u64_to_decimal(bytes, &mut bbuf);
                    // SAFETY: Valid memory or trusted environment
                    unsafe {
                        write_all(fd, b"lines=");
                        write_all(fd, l_s);
                        write_all(fd, b" words=");
                        write_all(fd, w_s);
                        write_all(fd, b" bytes=");
                        write_all(fd, b_s);
                        write_all(fd, NEWLINE);
                    }
                }
            }
        }
    } else if cmd == b"kill" {
        // kill <pid> <signum> — signal-delivery smoke. Both args
        // required; we parse two decimal integers from rest.
        let s = skip_ws(rest);
        let (pid_str, after) = split_first(s);
        let sig_str = trim_arg(after);
        let mut pid: i64 = 0;
        for &b in pid_str.iter() {
            if (b as char).is_ascii_digit() {
                pid = pid * 10 + ((b - b'0') as i64);
            } else {
                break;
            }
        }
        let mut signum: i32 = 0;
        for &b in sig_str.iter() {
            if (b as char).is_ascii_digit() {
                signum = signum * 10 + ((b - b'0') as i32);
            } else {
                break;
            }
        }
        if pid <= 0 || signum <= 0 {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"kill: usage: kill <pid> <signum>\n"); }
        } else {
            // SAFETY: Valid memory or trusted environment
            let r = unsafe { libc::kill(pid, signum) };
            if r != 0 {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"kill: failed\n"); }
            }
        }
    } else if cmd == b"exec" {
        // exec <path> — POSIX-style replace-current-task with the
        // ELF at <path>. Argv passed: ["<path>"] (basename
        // convention is left to the caller's path). Envp empty.
        // On success this call NEVER returns — we never get to
        // print "unknown command" or anything else.
        let path = skip_ws(rest);
        // Also trim trailing whitespace + control chars.
        let path: &[u8] = {
            let mut end = path.len();
            while end > 0 && (path[end - 1] == b' ' || path[end - 1] < 0x20) {
                end -= 1;
            }
            &path[..end]
        };
        if path.is_empty() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"exec: missing path\n"); }
        } else {
            // Build a NUL-terminated path on the stack (cap at
            // 256 bytes — anything longer is rejected as bad
            // input).
            let mut pbuf = [0u8; 256];
            if path.len() >= pbuf.len() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"exec: path too long\n"); }
            } else {
                pbuf[..path.len()].copy_from_slice(path);
                let argv0 = pbuf.as_ptr() as *const i8;
                let argv: [*const i8; 2] = [argv0, core::ptr::null()];
                let envp: [*const i8; 1] = [core::ptr::null()];
                // SAFETY: Valid memory or trusted environment
                let rc = unsafe {
                    libc::execve(argv0, argv.as_ptr(), envp.as_ptr())
                };
                // execve returns only on failure.
                let mut buf = [0u8; 32];
                let s = u32_to_decimal(rc as u32, &mut buf);
                // SAFETY: Valid memory or trusted environment
                unsafe {
                    write_all(fd, b"exec: failed (rc=");
                    write_all(fd, s);
                    write_all(fd, b")\n");
                }
            }
        }
    } else if cmd == b"echo" {
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_all(fd, rest);
            write_all(fd, NEWLINE);
        }
    } else if cmd == b"uname" {
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_all(fd, b"NARF (microkernel)\n");
        }
    } else if cmd == b"pid" {
        // SAFETY: Valid memory or trusted environment
        let pid = unsafe { libc::getpid() };
        let mut buf = [0u8; 12];
        let s = u32_to_decimal(pid as u32, &mut buf);
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_all(fd, b"pid: ");
            write_all(fd, s);
            write_all(fd, NEWLINE);
        }
    } else if cmd == b"termtest" {
        // termtest — exercise tcgetattr / tcsetattr round-trip:
        //   1. tcgetattr(stdin) → snapshot
        //   2. flip a flag, tcsetattr → write back
        //   3. tcgetattr again → confirm flag persists
        //   4. restore original
        termtest_run(fd);
    } else if cmd == b"condwait" {
        // condwait — spawn 4 threads that cond_wait on a shared
        // condvar; main sleeps 50ms then broadcasts; all threads
        // wake, increment a counter, exit. Main joins all and
        // verifies the counter == 4.
        condwait_run(fd);
    } else if cmd == b"polltest" {
        // polltest — exercise eventfd + poll + timerfd:
        //   1. eventfd; poll(events=POLLIN, timeout=10ms) → 0 (timeout)
        //   2. write 1 to the eventfd
        //   3. poll → 1 (ready)
        //   4. read 8 bytes → counter value 1
        //   5. timerfd 50ms one-shot; poll(timeout=200ms) → 1 (ready)
        polltest_run(fd);
    } else if cmd == b"tcpwire" {
        // tcpwire — try to connect to 10.0.2.2:7777 over the
        // wire (QEMU user-net forwards to the host's gateway).
        // Reports the connect rc; a host-side `nc -l 7777` is
        // needed to actually see ESTABLISHED.
        tcpwire_run(fd);
    } else if cmd == b"pidtest" {
        // pidtest — read /proc/self/{stat,comm,status},
        // /proc/<our-pid>/comm, verify pid matches.
        pidtest_run(fd);
    } else if cmd == b"flocktest" {
        // flocktest — open the same path twice; first dup gets
        // LOCK_EX, second dup's LOCK_EX|LOCK_NB fails (EX held);
        // unlock the first, second succeeds. Validates per-file
        // lock state under the dispatcher.
        flocktest_run(fd);
    } else if cmd == b"mqtest" {
        // mqtest — open a POSIX message queue, send "hello", receive,
        // verify, unlink.
        mqtest_run(fd);
    } else if cmd == b"proctest" {
        // proctest — read /proc/cpuinfo + /proc/uptime + /proc/mounts;
        // verify each is non-empty and starts with the expected prefix.
        proctest_run(fd);
    } else if cmd == b"udptest" {
        // udptest — bind two UDP sockets on 127.0.0.1:9000 / :9001;
        // one sendto's "ping" to the other; recvfrom verifies the
        // payload + the peer (port 9000) appears.
        udptest_run(fd);
    } else if cmd == b"entropytest" {
        // entropytest — getrandom 32 bytes twice; assert non-zero
        // and non-equal (would fail on a stuck-zero PRNG / would
        // statistically never repeat with 256 bits).
        entropytest_run(fd);
    } else if cmd == b"shmtest" {
        // shmtest — shm_open + ftruncate + 2-thread sem coordination.
        // Thread A creates a shm segment, writes "hello", sem_post.
        // Thread B sem_waits, opens the same shm, reads, verifies.
        shmtest_run(fd);
    } else if cmd == b"tcptest" {
        // tcptest — same shape as socktest but AF_INET / 127.0.0.1
        // / port 8000. Worker thread binds + listens + accepts +
        // reads "ping", writes "pong"; parent connects + writes
        // "ping" + reads "pong" + joins. Validates AF_INET TCP
        // loopback through the same dispatcher AF_UNIX uses.
        tcptest_run(fd);
    } else if cmd == b"socktest" {
        // socktest — spawn a worker that binds an AF_UNIX listener
        // at /sock/test, accepts one connection, reads "ping" and
        // writes "pong". Parent connects, writes "ping", reads
        // "pong", joins. Validates socket / bind / listen /
        // accept / connect / send / recv end-to-end.
        socktest_run(fd);
    } else if cmd == b"threads" {
        // threads <N> — spawn N threads, each increments a shared
        // atomic counter K times, joins all, prints total. Exercises
        // the full clone -> trampoline -> exit -> futex_wake -> join
        // loop end-to-end.
        let s = skip_ws(rest);
        let mut n: i32 = 0;
        for &b in s.iter() {
            if (b as char).is_ascii_digit() {
                n = n * 10 + ((b - b'0') as i32);
            } else {
                break;
            }
        }
        if n <= 0 || n > 16 {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"threads: pass 1..16\n"); }
        } else {
            const K: u32 = 1000;
            COUNTER.store(0, core::sync::atomic::Ordering::SeqCst);
            extern "C" fn worker(_arg: *mut core::ffi::c_void) -> *mut core::ffi::c_void {
                use core::sync::atomic::Ordering;
                for _ in 0..K {
                    COUNTER.fetch_add(1, Ordering::SeqCst);
                }
                core::ptr::null_mut()
            }
            let mut tids = [0u64; 16];
            for i in 0..n as usize {
                let attr = core::ptr::null::<libc::pthread_attr_t>();
                // SAFETY: Valid memory or trusted environment
                let _rc = unsafe {
                    libc::pthread_create(
                        &mut tids[i] as *mut u64,
                        attr,
                        worker,
                        core::ptr::null_mut(),
                    )
                };
            }
            for i in 0..n as usize {
                // SAFETY: Valid memory or trusted environment
                let _ = unsafe {
                    libc::pthread_join(tids[i], core::ptr::null_mut())
                };
            }
            let total = COUNTER.load(core::sync::atomic::Ordering::SeqCst);
            let mut buf = [0u8; 16];
            let s = u32_to_decimal(total, &mut buf);
            // SAFETY: Valid memory or trusted environment
            unsafe {
                write_all(fd, b"threads: total=");
                write_all(fd, s);
                write_all(fd, b" expected=");
                let mut e_buf = [0u8; 16];
                let e_s = u32_to_decimal((n as u32) * K, &mut e_buf);
                write_all(fd, e_s);
                write_all(fd, NEWLINE);
            }
        }
    } else if cmd == b"raise" {
        // raise <signum> — install a tiny handler for the named
        // signal, raise(signum) to deliver it to ourselves, then
        // confirm the handler ran. Exercises the full kill ->
        // delivery -> sigreturn loop.
        let s = skip_ws(rest);
        let mut signum: i32 = 0;
        for &b in s.iter() {
            if (b as char).is_ascii_digit() {
                signum = signum * 10 + ((b - b'0') as i32);
            } else {
                break;
            }
        }
        if signum == 0 {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"raise: missing signum\n"); }
        } else {
            // Install the smoke handler. RAISED counts hits.
            extern "C" fn smoke_handler(_n: i32) {
                use core::sync::atomic::Ordering;
                RAISED.fetch_add(1, Ordering::SeqCst);
            }
            // SAFETY: Valid memory or trusted environment
            let prior = unsafe {
                libc::signal(signum, smoke_handler as usize)
            };
            let _ = prior;
            // Self-deliver via raise(2).
            // SAFETY: Valid memory or trusted environment
            let r = unsafe { libc::raise(signum) };
            // Read back the count and report.
            let count = RAISED.load(core::sync::atomic::Ordering::SeqCst);
            let mut buf = [0u8; 12];
            let s = u32_to_decimal(count, &mut buf);
            // SAFETY: Valid memory or trusted environment
            unsafe {
                write_all(fd, b"raise: rc=");
                let mut rc_buf = [0u8; 12];
                let rc_s = u32_to_decimal(r as u32, &mut rc_buf);
                write_all(fd, rc_s);
                write_all(fd, b" handler-hits=");
                write_all(fd, s);
                write_all(fd, NEWLINE);
            }
        }
    } else if cmd == b"cat" {
        // cat <path> — read the file at <path> and write its bytes
        // to stdout. No flags, no concatenation across args; a
        // single path per call. Bounded read at 64 KiB so a runaway
        // pseudo-file doesn't fill the console buffer.
        let path = skip_ws(rest);
        let path: &[u8] = {
            let mut end = path.len();
            while end > 0 && (path[end - 1] == b' ' || path[end - 1] < 0x20) {
                end -= 1;
            }
            &path[..end]
        };
        if path.is_empty() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"cat: missing path\n"); }
        } else {
            // posix_open wants a NUL-terminated C string.
            let mut pbuf = [0u8; 256];
            if path.len() + 1 >= pbuf.len() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"cat: path too long\n"); }
            } else {
                pbuf[..path.len()].copy_from_slice(path);
                // SAFETY: Valid memory or trusted environment
                let in_fd = unsafe {
                    libc::posix_open(pbuf.as_ptr() as *const i8, libc::O_RDONLY, 0)
                };
                if in_fd < 0 {
                    // SAFETY: Valid memory or trusted environment
                    unsafe { write_all(fd, b"cat: open failed\n"); }
                } else {
                    let mut buf = [0u8; 1024];
                    let mut total: usize = 0;
                    loop {
                        // SAFETY: Valid memory or trusted environment
                        let n = unsafe {
                            libc::posix_read(in_fd, buf.as_mut_ptr() as *mut _, buf.len())
                        };
                        if n <= 0 || total >= 64 * 1024 {
                            break;
                        }
                        // SAFETY: Valid memory or trusted environment
                        unsafe { write_all(fd, &buf[..n as usize]); }
                        total += n as usize;
                    }
                    // SAFETY: Valid memory or trusted environment
                    unsafe { libc::posix_close(in_fd); }
                }
            }
        }
    } else if cmd == b"ls" {
        // ls [path] — directory listing. Default to "/" when no
        // path supplied. Uses opendir/readdir from narf-libc.
        let path = skip_ws(rest);
        let path: &[u8] = {
            let mut end = path.len();
            while end > 0 && (path[end - 1] == b' ' || path[end - 1] < 0x20) {
                end -= 1;
            }
            &path[..end]
        };
        let default: &[u8] = b"/";
        let path = if path.is_empty() { default } else { path };
        let mut pbuf = [0u8; 256];
        if path.len() + 1 >= pbuf.len() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"ls: path too long\n"); }
        } else {
            pbuf[..path.len()].copy_from_slice(path);
            // SAFETY: Valid memory or trusted environment
            let dir = unsafe { libc::opendir(pbuf.as_ptr() as *const i8) };
            if dir.is_null() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"ls: opendir failed\n"); }
            } else {
                loop {
                    // SAFETY: Valid memory or trusted environment
                    let ent = unsafe { libc::readdir(dir) };
                    if ent.is_null() {
                        break;
                    }
                    // dirent.d_name is a C string; find its length.
                    // SAFETY: Valid memory or trusted environment
                    let name_ptr = unsafe {
                        core::ptr::addr_of!((*ent).d_name) as *const u8
                    };
                    let mut nlen = 0usize;
                    // SAFETY: Valid memory or trusted environment
                    while nlen < 256 && unsafe { *name_ptr.add(nlen) } != 0 {
                        nlen += 1;
                    }
                    // SAFETY: Valid memory or trusted environment
                    let name = unsafe { core::slice::from_raw_parts(name_ptr, nlen) };
                    // SAFETY: Valid memory or trusted environment
                    unsafe {
                        write_all(fd, name);
                        write_all(fd, NEWLINE);
                    }
                }
                // SAFETY: Valid memory or trusted environment
                unsafe { libc::closedir(dir); }
            }
        }
    } else if cmd == b"dmesg" {
        // Read the kernel log ring via /dev/kmsg. Open + read in a
        // loop with a 4 KiB buffer; print to fd. A nonblocking read
        // reports EAGAIN once it reaches the current end of the live log,
        // which is the natural end of this one-shot output. Linux's `-T`,
        // `-w` (follow), `-l` (level filter) etc. land later.
        let mut kpath = *b"/dev/kmsg\0";
        // SAFETY: Valid memory or trusted environment
        let kfd = unsafe {
            libc::posix::open(
                kpath.as_mut_ptr() as *mut i8,
                libc::fd::O_NONBLOCK as i32,
                0,
            )
        };
        if kfd < 0 {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"dmesg: cannot open /dev/kmsg\n"); }
        } else {
            let mut chunk = [0u8; 4096];
            loop {
                // SAFETY: Valid memory or trusted environment
                let n = unsafe {
                    libc::posix::read(kfd, chunk.as_mut_ptr() as *mut _, chunk.len())
                };
                if n <= 0 {
                    break;
                }
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, &chunk[..n as usize]); }
            }
            // SAFETY: Valid memory or trusted environment
            let _ = unsafe { libc::posix::close(kfd) };
        }
    } else if cmd == b"grep" {
        run_grep(fd, rest);
    } else if cmd == b"head" {
        // head [-n N] [FILE] — print first N lines of FILE or stdin.
        // Default N = 10.
        let mut s = skip_ws(rest);
        let mut limit: usize = 10;
        if s.starts_with(b"-n") {
            // Either "-n10" or "-n 10".
            let mut num = &s[2..];
            if num.starts_with(b" ") || num.starts_with(b"\t") {
                num = skip_ws(num);
            }
            let num_end = num
                .iter()
                .position(|&b| b == b' ' || b == b'\t' || b < 0x20)
                .unwrap_or(num.len());
            let parsed: usize = num[..num_end]
                .iter()
                .fold(0usize, |acc, &b| {
                    if b.is_ascii_digit() {
                        acc * 10 + (b - b'0') as usize
                    } else {
                        acc
                    }
                });
            if parsed > 0 {
                limit = parsed;
            }
            s = skip_ws(&num[num_end..]);
        }
        let file = trim_arg(s);
        let mut owned_fd: i32 = -1;
        let src_fd = if file.is_empty() {
            0
        } else {
            let mut pbuf = [0u8; 256];
            if file.len() + 1 >= pbuf.len() {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"head: path too long\n"); }
                return true;
            }
            pbuf[..file.len()].copy_from_slice(file);
            // SAFETY: Valid memory or trusted environment
            let f = unsafe { libc::posix::open(pbuf.as_mut_ptr() as *mut i8, 0, 0) };
            if f < 0 {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"head: cannot open file\n"); }
                return true;
            }
            owned_fd = f;
            f
        };
        let mut buf = [0u8; 4096];
        let mut line = [0u8; 4096];
        let mut llen = 0usize;
        let mut emitted = 0usize;
        'outer: loop {
            // SAFETY: Valid memory or trusted environment
            let n = unsafe { libc::posix::read(src_fd, buf.as_mut_ptr() as *mut _, buf.len()) };
            if n <= 0 { break; }
            for &b in &buf[..n as usize] {
                if b == b'\n' {
                    // SAFETY: Valid memory or trusted environment
                    unsafe {
                        write_all(fd, &line[..llen]);
                        write_all(fd, NEWLINE);
                    }
                    emitted += 1;
                    llen = 0;
                    if emitted >= limit {
                        break 'outer;
                    }
                } else if llen < line.len() {
                    line[llen] = b;
                    llen += 1;
                }
            }
        }
        if emitted < limit && llen > 0 {
            // SAFETY: Valid memory or trusted environment
            unsafe {
                write_all(fd, &line[..llen]);
                write_all(fd, NEWLINE);
            }
        }
        if owned_fd >= 0 {
            // SAFETY: Valid memory or trusted environment
            let _ = unsafe { libc::posix::close(owned_fd) };
        }
    } else if cmd == b"exit" {
        return false;
    } else {
        // SAFETY: Valid memory or trusted environment
        unsafe {
            write_all(fd, b"unknown command: ");
            write_all(fd, cmd);
            write_all(fd, NEWLINE);
            write_all(fd, b"type 'help' for the built-in list\n");
        }
    }
    true
}

/// `grep [-i] [-v] [-m N] PATTERN [FILE]` — line-oriented literal
/// substring search. Reads stdin (fd 0) or FILE; prints lines
/// matching (or not matching, with `-v`) the literal PATTERN.
///
/// Flags are parsed left-to-right; combined short flags like
/// `-iv` work, `-m N` (or `-mN`) caps output to N matches.
///
/// Implementation note: previously this was a closures-with-
/// mutable-state mess that buried bugs. Rewritten flat — one
/// function, no closures, line buffer + read loop only.
fn run_grep(fd: i32, rest: &[u8]) {
    // Parse flags.
    let mut s = skip_ws(rest);
    let mut ci = false;
    let mut inv = false;
    let mut max_count: usize = usize::MAX;
    loop {
        if s.starts_with(b"-m") {
            let after_m = &s[2..];
            let after_m = skip_ws_or_self(after_m);
            let num_end = after_m
                .iter()
                .position(|&b| b == b' ' || b == b'\t' || b < 0x20)
                .unwrap_or(after_m.len());
            let mut n = 0usize;
            for &b in &after_m[..num_end] {
                if b.is_ascii_digit() {
                    n = n * 10 + (b - b'0') as usize;
                }
            }
            if n > 0 {
                max_count = n;
            }
            s = skip_ws(&after_m[num_end..]);
            continue;
        }
        if s.starts_with(b"-") && s.len() >= 2 && s[1] != b' ' && s[1] != b'\t' {
            let flag_end = s
                .iter()
                .position(|&b| b == b' ' || b == b'\t' || b < 0x20)
                .unwrap_or(s.len());
            let mut ok = true;
            for &c in &s[1..flag_end] {
                match c {
                    b'i' => ci = true,
                    b'v' => inv = true,
                    _ => { ok = false; break; }
                }
            }
            if !ok {
                break;
            }
            s = skip_ws(&s[flag_end..]);
            continue;
        }
        break;
    }
    // Pattern + optional file. Honour "..." / '...' so a
    // multi-word pattern survives the shell's whitespace split
    // (the shell itself doesn't strip quotes — grep does).
    let (pattern_raw, pat_end) = if !s.is_empty() && (s[0] == b'"' || s[0] == b'\'') {
        let quote = s[0];
        let inner = &s[1..];
        match inner.iter().position(|&b| b == quote) {
            Some(close) => (&inner[..close], close + 2),
            None => {
                // SAFETY: Valid memory or trusted environment
                unsafe { write_all(fd, b"grep: unterminated quote\n"); }
                return;
            }
        }
    } else {
        let end = s
            .iter()
            .position(|&b| b == b' ' || b == b'\t' || b < 0x20)
            .unwrap_or(s.len());
        (&s[..end], end)
    };
    if pat_end == 0 || pattern_raw.is_empty() {
        // SAFETY: Valid memory or trusted environment
        unsafe { write_all(fd, b"grep: usage: grep [-i] [-v] [-m N] PATTERN [FILE]\n"); }
        return;
    }
    let mut pat = [0u8; 256];
    let pat_len = pattern_raw.len().min(pat.len());
    for i in 0..pat_len {
        pat[i] = if ci { ascii_lower(pattern_raw[i]) } else { pattern_raw[i] };
    }
    let pattern = &pat[..pat_len];
    let file = trim_arg(&s[pat_end..]);
    let mut owned: i32 = -1;
    let src = if file.is_empty() {
        0i32
    } else {
        let mut pbuf = [0u8; 256];
        if file.len() + 1 >= pbuf.len() {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"grep: path too long\n"); }
            return;
        }
        pbuf[..file.len()].copy_from_slice(file);
        // SAFETY: Valid memory or trusted environment
        let f = unsafe { libc::posix::open(pbuf.as_mut_ptr() as *mut i8, 0, 0) };
        if f < 0 {
            // SAFETY: Valid memory or trusted environment
            unsafe { write_all(fd, b"grep: cannot open file\n"); }
            return;
        }
        owned = f;
        f
    };
    // Line-by-line scan.
    let mut buf = [0u8; 4096];
    let mut line = [0u8; 4096];
    let mut llen: usize = 0;
    let mut matched: usize = 0;
    let mut done = false;
    while !done {
        // SAFETY: Valid memory or trusted environment
        let n = unsafe { libc::posix::read(src, buf.as_mut_ptr() as *mut _, buf.len()) };
        if n <= 0 {
            break;
        }
        for i in 0..n as usize {
            let b = buf[i];
            if b == b'\n' {
                // Test the assembled line.
                let mut hit;
                if ci {
                    let mut lower = [0u8; 4096];
                    for j in 0..llen {
                        lower[j] = ascii_lower(line[j]);
                    }
                    hit = line_contains(&lower[..llen], pattern);
                } else {
                    hit = line_contains(&line[..llen], pattern);
                }
                if inv {
                    hit = !hit;
                }
                if hit {
                    // SAFETY: Valid memory or trusted environment
                    unsafe {
                        write_all(fd, &line[..llen]);
                        write_all(fd, NEWLINE);
                    }
                    matched += 1;
                    if matched >= max_count {
                        done = true;
                        break;
                    }
                }
                llen = 0;
            } else if llen < line.len() {
                line[llen] = b;
                llen += 1;
            }
            // overflow drops byte until newline — intentional
        }
    }
    // Trailing line without \n.
    if !done && llen > 0 && matched < max_count {
        let mut hit;
        if ci {
            let mut lower = [0u8; 4096];
            for j in 0..llen {
                lower[j] = ascii_lower(line[j]);
            }
            hit = line_contains(&lower[..llen], pattern);
        } else {
            hit = line_contains(&line[..llen], pattern);
        }
        if inv {
            hit = !hit;
        }
        if hit {
            // SAFETY: Valid memory or trusted environment
            unsafe {
                write_all(fd, &line[..llen]);
                write_all(fd, NEWLINE);
            }
        }
    }
    if owned >= 0 {
        // SAFETY: Valid memory or trusted environment
        let _ = unsafe { libc::posix::close(owned) };
    }
}

/// `skip_ws` but only advances if there IS leading whitespace,
/// otherwise returns the input unchanged. Used by `-m N` parsing
/// where the `N` arg may be glued (`-mN`) or separated (`-m N`).
fn skip_ws_or_self(s: &[u8]) -> &[u8] {
    if s.starts_with(b" ") || s.starts_with(b"\t") {
        skip_ws(s)
    } else {
        s
    }
}

/// ASCII case-fold: A..Z → a..z, everything else passes through.
/// Used by `grep -i` to normalise both pattern and line bytes
/// before comparing. No Unicode case-folding.
fn ascii_lower(b: u8) -> u8 {
    if b.is_ascii_uppercase() {
        b + 32
    } else {
        b
    }
}

/// Naive literal substring search. Returns true iff `needle`
/// appears anywhere in `haystack`. Used by `grep` to match
/// pattern-against-line. No regex, no character classes — `grep`
/// in NARF's shell is for boot-log filtering, not POSIX BRE
/// compliance.
fn line_contains(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() {
        return true;
    }
    if needle.len() > haystack.len() {
        return false;
    }
    let last = haystack.len() - needle.len();
    let mut i = 0usize;
    while i <= last {
        if &haystack[i..i + needle.len()] == needle {
            return true;
        }
        i += 1;
    }
    false
}

/// Strip leading whitespace + trailing whitespace/control bytes from
/// the back of an arg slice. Used by the path-taking builtins so a
/// stray trailing CR (from CRLF terminals) or padding space doesn't
/// land inside the NUL-terminated buffer the syscall sees.
fn trim_arg(s: &[u8]) -> &[u8] {
    let s = skip_ws(s);
    let mut end = s.len();
    while end > 0 && (s[end - 1] == b' ' || s[end - 1] < 0x20) {
        end -= 1;
    }
    &s[..end]
}

fn u64_to_decimal(mut v: u64, buf: &mut [u8]) -> &[u8] {
    if v == 0 {
        buf[0] = b'0';
        return &buf[..1];
    }
    let mut tmp = [0u8; 24];
    let mut i = 0;
    while v != 0 {
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
        i += 1;
    }
    for (j, &c) in tmp[..i].iter().rev().enumerate() {
        buf[j] = c;
    }
    &buf[..i]
}

fn u32_to_octal(mut v: u32, buf: &mut [u8]) -> &[u8] {
    if v == 0 {
        buf[0] = b'0';
        return &buf[..1];
    }
    let mut tmp = [0u8; 12];
    let mut i = 0;
    while v != 0 {
        tmp[i] = b'0' + (v & 0o7) as u8;
        v >>= 3;
        i += 1;
    }
    for (j, &c) in tmp[..i].iter().rev().enumerate() {
        buf[j] = c;
    }
    &buf[..i]
}

fn u32_to_decimal(mut v: u32, buf: &mut [u8]) -> &[u8] {
    if v == 0 {
        buf[0] = b'0';
        return &buf[..1];
    }
    let mut tmp = [0u8; 12];
    let mut i = 0;
    while v != 0 {
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
        i += 1;
    }
    for (j, &c) in tmp[..i].iter().rev().enumerate() {
        buf[j] = c;
    }
    &buf[..i]
}

#[no_mangle]
#[allow(clippy::not_unsafe_ptr_arg_deref)] // argv is kernel-provided; entry signature is fixed
pub extern "C" fn main(_argc: i32, _argv: *const *const u8, _envp: *const *const u8) -> i32 {
    // SAFETY: Valid memory or trusted environment
    unsafe {
        libc::puts(b"NARF shell -- type 'help' for commands.\n\0".as_ptr());

        let fd = open_console();
        if fd < 0 {
            libc::puts(b"shell: failed to open /dev/console\n\0".as_ptr());
            return 1;
        }

        let mut line = [0u8; LINE_BUF];
        // Last command exit code — tracked so `&&`/`||` decisions work.
        let mut last_exit: i32 = 0;

        loop {
            // Prompt.
            write_all(fd, PROMPT);

            // Line editor. The console is in cooked mode (ICANON|ECHO)
            // by default, so the kernel line discipline (console_tty) now
            // handles echo, backspace/^U editing, and line buffering —
            // `read` returns a whole line terminated by '\n' and parks on
            // the input IRQ until one is ready. We just accumulate the
            // returned bytes up to the newline; no local echo (the kernel
            // already echoed) and no per-byte backspace handling (the
            // discipline already applied it).
            let mut len = 0usize;
            loop {
                let b = match read_byte(fd) {
                    Some(b) => b,
                    None => return 0,
                };
                match b {
                    // End of a cooked line (the discipline echoed the \n).
                    b'\n' | b'\r' => break,
                    // Printable: append. The discipline already echoed it.
                    0x20..=0x7e if len < LINE_BUF => {
                        line[len] = b;
                        len += 1;
                    }
                    // Line full or non-printable control: drop.
                    _ => {}
                }
            }

            let input = &line[..len];
            // Route through the new parser + exec engine.
            // `dispatch_line` (the built-in table) is reached from
            // `exec::dispatch_builtin_inproc` when fork is unavailable
            // or the command is a built-in.
            let cmd = parser::parse_line(input);
            let keep = exec::execute(fd, &cmd, &mut last_exit);
            if !keep {
                write_all(fd, b"shell: bye\n");
                return 0;
            }
        }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {
        core::hint::spin_loop();
    }
}
