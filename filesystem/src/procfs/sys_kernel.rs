// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/proc/sys/kernel/*` sysctl table — Linux-compatible kernel tunables.
//!
//! Every key is registered at boot via `register_all()`. Writable keys
//! store their values in `IrqSafeSpinLock`-guarded statics; read-only
//! stubs return fixed strings.
//!
//! Linux ref: `kernel/sysctl.c` — the `kern_table[]` array. Values
//! are chosen to match Linux defaults where NARF has no policy of its
//! own; N/A stubs (modprobe, dmesg_restrict for capabilities) are
//! documented at each key.
//!
//! ## `/proc/sys/kernel/random/*`
//!
//! `entropy_avail` reports the real state of the `csprng` pool
//! (`entropy_avail_bits()`: 4096 once seeded, 0 while unseeded —
//! issue #1026). `uuid` is a fresh RFC 4122 version 4 UUID per read and
//! `boot_id` one generated at first read and then fixed for the boot
//! (`drivers/char/random.c` `proc_do_uuid`). Both are drawn from the
//! `csprng` pool (`csprng::fill`) and always answer, also while
//! the pool is unseeded, as Linux's do.

extern crate alloc;

use crate::tcb_map::ArenaString;
use alloc::format;
use alloc::string::String;
use core::sync::atomic::{AtomicBool, AtomicI32, AtomicU32, AtomicUsize, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_observability::watchdog::{LockupKnob, LOCKUP_CONFIG};
use narf_scheduler::cpu_capacity::SCHED_CAPACITY_SCALE;
use narf_scheduler::deadline::ParamError;
use narf_scheduler::uclamp::ClampSysctl;

use super::sys::{register_sysctl, SysctlEntry};
use crate::FsError;

// ── Writable state storage ───────────────────────────────────────
//
// Each writable key gets its own static so reads and writes don't
// contend on a single lock.  String fields use IrqSafeSpinLock<String>;
// numeric fields use atomics where possible.

static HOSTNAME: IrqSafeSpinLock<ArenaString> = IrqSafeSpinLock::new(ArenaString::new());
static DOMAINNAME: IrqSafeSpinLock<ArenaString> = IrqSafeSpinLock::new(ArenaString::new());
static PRINTK_DEVKMSG: IrqSafeSpinLock<ArenaString> = IrqSafeSpinLock::new(ArenaString::new());
static CORE_PATTERN: IrqSafeSpinLock<ArenaString> = IrqSafeSpinLock::new(ArenaString::new());

static CORE_USES_PID: AtomicI32 = AtomicI32::new(0);
/// `kernel.poweroff_cmd` (`kernel/reboot.c::poweroff_cmd`); `None` until
/// first written = [`DEFAULT_POWEROFF_CMD`].
static POWEROFF_CMD: IrqSafeSpinLock<Option<ArenaString>> = IrqSafeSpinLock::new(None);
static CORE_PIPE_LIMIT: AtomicU32 = AtomicU32::new(0);

static PID_MAX: AtomicU32 = AtomicU32::new(32768);
static RANDOMIZE_VA_SPACE: AtomicU32 = AtomicU32::new(2);
// `kernel.sched_rt_runtime_us` / `kernel.sched_rt_period_us` live in
// the scheduler (`narf_scheduler::tunables`), which enforces them on
// what deadline tasks may reserve; procfs only presents them. Storing a
// second copy here would let a write read back correctly while
// changing nothing.
/// Boot value of `kernel.perf_event_paranoid`: 2, Linux's
/// `sysctl_perf_event_paranoid` (`kernel/events/core.c`). An ordinary user
/// profiles its own tasks in user mode; kernel samples are refused above 1,
/// CPU-wide events above 0 and raw tracepoint data above -1, except with
/// CAP_PERFMON (`perf_check_permission`). Above 1 [`super::kallsyms`] also
/// keeps kernel addresses to `CAP_SYSLOG` holders when `kptr_restrict` is 0.
///
/// Where every user may profile the kernel, boot with
/// `sysctl.kernel.perf_event_paranoid=1` or write 1 to the file.
pub const PERF_EVENT_PARANOID_DEFAULT: i32 = 2;
static PERF_EVENT_PARANOID: AtomicI32 = AtomicI32::new(PERF_EVENT_PARANOID_DEFAULT);
/// `kernel.perf_event_mlock_kb` (`kernel/events/core.c::sysctl_perf_event_mlock`).
static PERF_EVENT_MLOCK_KB: AtomicI32 = AtomicI32::new(PERF_EVENT_MLOCK_KB_DEFAULT);

// ── boot_id — generated once, then fixed ────────────────────────

static BOOT_ID: IrqSafeSpinLock<ArenaString> = IrqSafeSpinLock::new(ArenaString::new());

/// Format 16 bytes as an RFC-4122-shaped UUID string.
/// Version bits (4) and variant bits (2) are set in the standard
/// positions; the remaining bits come from `bytes`.
fn fmt_uuid(bytes: [u8; 16]) -> String {
    // Force version = 4 (bits 7..4 of byte 6) and variant = 0b10
    // (bits 7..6 of byte 8) per RFC 4122 §4.4.
    let mut b = bytes;
    b[6] = (b[6] & 0x0F) | 0x40;
    b[8] = (b[8] & 0x3F) | 0x80;
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[0], b[1], b[2], b[3],
        b[4], b[5],
        b[6], b[7],
        b[8], b[9],
        b[10], b[11], b[12], b[13], b[14], b[15],
    )
}

/// A version 4 UUID from the CSPRNG pool (Linux `generate_random_uuid`).
fn random_uuid() -> String {
    let mut bytes = [0u8; 16];
    crate::csprng::fill(&mut bytes);
    fmt_uuid(bytes)
}

/// The UUID of this boot: drawn by the first reader, the same for everyone
/// afterwards.
fn boot_id() -> String {
    {
        let id = BOOT_ID.lock();
        if !id.is_empty() {
            return String::from(id.as_str());
        }
    }
    // Drawn with the lock dropped: a seed attempt may spin on the hardware
    // source. A reader that lost the race returns the winner's value.
    let fresh = random_uuid();
    let mut id = BOOT_ID.lock();
    if id.is_empty() {
        *id = ArenaString::copy_from_str(&fresh);
    }
    String::from(id.as_str())
}

// ── Initialise string defaults ───────────────────────────────────

fn ensure_defaults() {
    // hostname default — only set if still empty (first call at boot).
    {
        let mut g = HOSTNAME.lock();
        if g.is_empty() {
            *g = ArenaString::copy_from_str("narf");
        }
    }
    {
        let mut g = DOMAINNAME.lock();
        if g.is_empty() {
            *g = ArenaString::copy_from_str("(none)");
        }
    }
    {
        let mut g = PRINTK_DEVKMSG.lock();
        if g.is_empty() {
            *g = ArenaString::copy_from_str("on");
        }
    }
    {
        let mut g = CORE_PATTERN.lock();
        if g.is_empty() {
            *g = ArenaString::copy_from_str("core");
        }
    }
}

// ── Read/write handlers ─────────────────────────────────────────

// ── UTS hooks ───────────────────────────────────────────────────
//
// `/proc/sys/kernel/{hostname,domainname}` are not storage of their own. In
// Linux they ARE the current UTS namespace's `nodename`/`domainname`
// (`proc_do_uts_string` resolves `current->nsproxy->uts_ns`), which is the
// same memory `sethostname(2)` writes and `gethostname(2)`/`uname(2)` read.
//
// NARF used to keep a separate `String` here, so `hostname foo` through
// /proc and through the syscall updated different variables and each read
// back its own. These hooks route both to the UTS resolution in
// `narf-userspace`, which owns namespaces and cannot be seen from this
// crate; `frame::cross_crate_init` installs them.
//
// Before they are installed -- early boot, and unit tests that never bring
// userspace up -- the statics below still back the files, so a read has
// something coherent to return. Both sides default to "narf", so the
// handover does not change the observed value.
type UtsGetFn = fn() -> String;
type UtsSetFn = fn(&str) -> Result<(), ()>;

static UTS_HOSTNAME_GET: AtomicUsize = AtomicUsize::new(0);
static UTS_HOSTNAME_SET: AtomicUsize = AtomicUsize::new(0);
static UTS_DOMAINNAME_GET: AtomicUsize = AtomicUsize::new(0);
static UTS_DOMAINNAME_SET: AtomicUsize = AtomicUsize::new(0);

/// Route the UTS sysctl keys at the real namespace state. Idempotent.
pub fn install_uts_hooks(
    hostname: UtsGetFn,
    set_hostname: UtsSetFn,
    domainname: UtsGetFn,
    set_domainname: UtsSetFn,
) {
    UTS_HOSTNAME_GET.store(hostname as usize, Ordering::Release);
    UTS_HOSTNAME_SET.store(set_hostname as usize, Ordering::Release);
    UTS_DOMAINNAME_GET.store(domainname as usize, Ordering::Release);
    UTS_DOMAINNAME_SET.store(set_domainname as usize, Ordering::Release);
}

fn uts_get(slot: &AtomicUsize) -> Option<String> {
    let v = slot.load(Ordering::Acquire);
    if v == 0 {
        return None;
    }
    // SAFETY: v was stored by install_uts_hooks as a UtsGetFn fn-pointer;
    // non-zero confirms it.
    let f: UtsGetFn = unsafe { core::mem::transmute(v) };
    Some(f())
}

fn uts_set(slot: &AtomicUsize, v: &str) -> Option<Result<(), ()>> {
    let p = slot.load(Ordering::Acquire);
    if p == 0 {
        return None;
    }
    // SAFETY: p was stored by install_uts_hooks as a UtsSetFn fn-pointer;
    // non-zero confirms it.
    let f: UtsSetFn = unsafe { core::mem::transmute(p) };
    Some(f(v))
}

fn read_hostname() -> String {
    if let Some(s) = uts_get(&UTS_HOSTNAME_GET) {
        return format!("{s}\n");
    }
    ensure_defaults();
    format!("{}\n", HOSTNAME.lock().as_str())
}
fn write_hostname(v: &str) -> Result<(), FsError> {
    if v.len() > 64 {
        return Err(FsError::InvalidData);
    }
    match uts_set(&UTS_HOSTNAME_SET, v) {
        // The hook refuses without CAP_SYS_ADMIN in the UTS namespace's user
        // namespace, matching `sethostname(2)`; Linux gets the same outcome
        // from the file's 0644 root ownership, which NARF does not enforce.
        Some(Err(())) => Err(FsError::PermissionDenied),
        Some(Ok(())) => Ok(()),
        None => {
            *HOSTNAME.lock() = ArenaString::copy_from_str(v);
            Ok(())
        }
    }
}

fn read_ostype() -> String {
    String::from("NARF\n")
}
fn read_osrelease() -> String {
    String::from(concat!(env!("CARGO_PKG_VERSION"), "\n"))
}
fn read_version() -> String {
    String::from(concat!("#1 NARF ", env!("CARGO_PKG_VERSION"), " SMP\n",))
}

fn read_domainname() -> String {
    if let Some(s) = uts_get(&UTS_DOMAINNAME_GET) {
        return format!("{s}\n");
    }
    ensure_defaults();
    format!("{}\n", DOMAINNAME.lock().as_str())
}
fn write_domainname(v: &str) -> Result<(), FsError> {
    if v.len() > 64 {
        return Err(FsError::InvalidData);
    }
    match uts_set(&UTS_DOMAINNAME_SET, v) {
        Some(Err(())) => Err(FsError::PermissionDenied),
        Some(Ok(())) => Ok(()),
        None => {
            *DOMAINNAME.lock() = ArenaString::copy_from_str(v);
            Ok(())
        }
    }
}

// ── kernel.pid_max ───────────────────────────────────────────────
//
// `kernel/pid.c::pid_table`: `proc_dointvec_minmax` over
// [pid_max_min = RESERVED_PIDS + 1, pid_max_max = PID_MAX_LIMIT]. The value
// is an EXCLUSIVE bound on allocated pids, and narf-userspace's pid
// allocator reads it live through [`pid_max`] — the file and the allocator
// are one number.
//
// LINUX-GAP: Linux raises pid_max_min to `PIDS_PER_CPU_MIN *
// num_possible_cpus()` on machines with more than 37 CPUs and keeps pid_max
// per pid namespace (6.14+); NARF has one global value.

/// `pid_max_min` (`RESERVED_PIDS + 1`).
pub const PID_MAX_MIN: u32 = 301;
/// `pid_max_max` (`PID_MAX_LIMIT` on 64-bit).
pub const PID_MAX_LIMIT: u32 = 4 * 1024 * 1024;

/// The live `kernel.pid_max`.
pub fn pid_max() -> u32 {
    PID_MAX.load(Ordering::Relaxed)
}

/// Set `kernel.pid_max`, with the sysctl's `[PID_MAX_MIN, PID_MAX_LIMIT]`
/// range check.
pub fn set_pid_max(n: u32) -> Result<(), FsError> {
    if !(PID_MAX_MIN..=PID_MAX_LIMIT).contains(&n) {
        return Err(FsError::InvalidData);
    }
    PID_MAX.store(n, Ordering::Relaxed);
    Ok(())
}

fn read_pid_max() -> String {
    format!("{}\n", pid_max())
}
fn write_pid_max(v: &str) -> Result<(), FsError> {
    let n = parse_dointvec_minmax(v, i64::from(PID_MAX_MIN), i64::from(PID_MAX_LIMIT))?;
    set_pid_max(n as u32)
}

// ── kernel.ns_last_pid ───────────────────────────────────────────
//
// `kernel/pid_namespace.c::pid_ns_ctl_handler`: mode 0666, the last pid
// allocated in the CALLER's active pid namespace (`idr_get_cursor - 1`);
// a write sets that namespace's cyclic cursor, gated on
// `checkpoint_restore_ns_capable` (EPERM). CRIU drives pid selection with
// it. The namespace state lives in narf-userspace, which installs the
// hooks; before that (early boot, filesystem-only tests) reads are "0" and
// writes are refused.
// ── /proc/sys/kernel/{sem,msg*,shm*} ────────────────────────────────
//
// `ipc/ipc_sysctl.c` registers eight per-IPC-namespace limits, all 0644
// except where noted, and the syscalls enforce whatever they hold:
// `kernel.sem` is the four-value `sem_ctls` vector, `msgmax`/`msgmnb`/
// `msgmni` bound a message, a queue and the queue count, `shmmax`/`shmall`/
// `shmmni` bound a segment, the total pages and the segment count, and
// `shm_rmid_forced` is 0/1.
//
// None of the files existed, so `sysctl -w kernel.msgmni=…` and every
// `/etc/sysctl.d` drop-in naming one got ENOENT (systemd-sysctl logs the
// failure and carries on) and no deployment could tighten or raise a limit.
// The values live with the IPC namespaces in `narf_userspace`; these are the
// eight `ctl_table` entries routed at them.
type IpcSysctlReadFn = fn(u8) -> String;
type IpcSysctlWriteFn = fn(u8, &str) -> Result<(), FsError>;
static IPC_SYSCTL_READ: AtomicUsize = AtomicUsize::new(0);
static IPC_SYSCTL_WRITE: AtomicUsize = AtomicUsize::new(0);

/// Route the IPC limit files at the SysV IPC namespaces. Idempotent.
pub fn install_ipc_sysctl_hooks(read: IpcSysctlReadFn, write: IpcSysctlWriteFn) {
    IPC_SYSCTL_READ.store(read as usize, Ordering::Release);
    IPC_SYSCTL_WRITE.store(write as usize, Ordering::Release);
}

pub(super) fn read_ipc_limit_for(key: u8) -> String {
    read_ipc_limit(key)
}

/// As [`read_ipc_limit_for`], for a write.
pub(super) fn write_ipc_limit_for(key: u8, value: &str) -> Result<(), FsError> {
    write_ipc_limit(key, value)
}

fn read_ipc_limit(key: u8) -> String {
    let v = IPC_SYSCTL_READ.load(Ordering::Acquire);
    if v == 0 {
        return String::from("0\n");
    }
    // SAFETY: only `install_ipc_sysctl_hooks` writes this cell, always from
    // an `IpcSysctlReadFn` fn-pointer; non-zero confirms it was stored.
    let f: IpcSysctlReadFn = unsafe { core::mem::transmute(v) };
    f(key)
}

fn write_ipc_limit(key: u8, value: &str) -> Result<(), FsError> {
    let v = IPC_SYSCTL_WRITE.load(Ordering::Acquire);
    if v == 0 {
        return Err(FsError::Unsupported);
    }
    // SAFETY: as in `read_ipc_limit`.
    let f: IpcSysctlWriteFn = unsafe { core::mem::transmute(v) };
    f(key, value)
}

// One pair per key, because a `ctl_table` entry carries plain fn pointers.
macro_rules! ipc_limit_file {
    ($read:ident, $write:ident, $index:expr) => {
        fn $read() -> String {
            read_ipc_limit($index)
        }
        fn $write(value: &str) -> Result<(), FsError> {
            write_ipc_limit($index, value)
        }
    };
}

ipc_limit_file!(read_ipc_sem, write_ipc_sem, 0);
ipc_limit_file!(read_ipc_msgmax, write_ipc_msgmax, 1);
ipc_limit_file!(read_ipc_msgmnb, write_ipc_msgmnb, 2);
ipc_limit_file!(read_ipc_msgmni, write_ipc_msgmni, 3);
ipc_limit_file!(read_ipc_shmmax, write_ipc_shmmax, 4);
ipc_limit_file!(read_ipc_shmall, write_ipc_shmall, 5);
ipc_limit_file!(read_ipc_shmmni, write_ipc_shmmni, 6);
ipc_limit_file!(read_ipc_shm_rmid_forced, write_ipc_shm_rmid_forced, 7);

type NsLastPidReadFn = fn() -> i64;
type NsLastPidWriteFn = fn(&str) -> Result<(), FsError>;
static NS_LAST_PID_READ: AtomicUsize = AtomicUsize::new(0);
static NS_LAST_PID_WRITE: AtomicUsize = AtomicUsize::new(0);

/// Route `/proc/sys/kernel/ns_last_pid` at the pid allocator. Idempotent.
pub fn install_ns_last_pid_hooks(read: NsLastPidReadFn, write: NsLastPidWriteFn) {
    NS_LAST_PID_READ.store(read as usize, Ordering::Release);
    NS_LAST_PID_WRITE.store(write as usize, Ordering::Release);
}

fn read_ns_last_pid() -> String {
    let v = NS_LAST_PID_READ.load(Ordering::Acquire);
    if v == 0 {
        return String::from("0\n");
    }
    // SAFETY: v was stored by install_ns_last_pid_hooks as a
    // NsLastPidReadFn fn-pointer; non-zero confirms it.
    let f: NsLastPidReadFn = unsafe { core::mem::transmute(v) };
    format!("{}\n", f())
}

/// O(1) `ns_last_pid` value for `/proc/loadavg`'s tail field: the most
/// recently allocated pid in the caller's namespace (Linux semantics),
/// or 0 when the pid hooks are not installed yet. Reuses the installed
/// `NS_LAST_PID_READ` hook — no new hook plumbing (issue #2134). The
/// previous `list_pids().max()` enumeration is gone; this is also more
/// faithful than it was, since Linux reports the most recently
/// allocated pid, not the greatest currently-live one.
pub fn ns_last_pid_value() -> i64 {
    let v = NS_LAST_PID_READ.load(Ordering::Acquire);
    if v == 0 {
        return 0;
    }
    // SAFETY: v was stored by install_ns_last_pid_hooks as a
    // NsLastPidReadFn fn-pointer; non-zero confirms it.
    let f: NsLastPidReadFn = unsafe { core::mem::transmute(v) };
    f()
}
fn write_ns_last_pid(v: &str) -> Result<(), FsError> {
    let p = NS_LAST_PID_WRITE.load(Ordering::Acquire);
    if p == 0 {
        return Err(FsError::OperationNotPermitted);
    }
    // SAFETY: p was stored by install_ns_last_pid_hooks as a
    // NsLastPidWriteFn fn-pointer; non-zero confirms it.
    let f: NsLastPidWriteFn = unsafe { core::mem::transmute(p) };
    f(v)
}

/// `proc_dointvec_minmax` input: `proc_get_long` skips surrounding
/// whitespace, takes an optional `-` and a base-0 number (`strtoul_lenient`:
/// `0x` hex, leading `0` octal), and anything else is EINVAL; a value outside
/// `[min, max]` is EINVAL too.
pub fn parse_dointvec_minmax(v: &str, min: i64, max: i64) -> Result<i64, FsError> {
    let t = v.trim();
    let (neg, digits) = match t.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, t),
    };
    let (body, radix) = if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        (hex, 16)
    } else if digits.len() > 1 && digits.starts_with('0') {
        (&digits[1..], 8)
    } else {
        (digits, 10)
    };
    if body.is_empty() || !body.chars().all(|c| c.is_digit(radix)) {
        return Err(FsError::InvalidData);
    }
    let magnitude = i64::from_str_radix(body, radix).map_err(|_| FsError::InvalidData)?;
    let value = if neg { -magnitude } else { magnitude };
    if value < min || value > max {
        return Err(FsError::InvalidData);
    }
    Ok(value)
}

// `fs/devpts/inode.c::pty_table`: kernel.pty.max and kernel.pty.reserve are
// 0644 `proc_dointvec_minmax` over [pty_limit_min = 0, pty_limit_max =
// INT_MAX]; kernel.pty.nr is the 0444 live count.
fn read_pty_max() -> String {
    format!("{}\n", crate::devfs_pty::pty_limit())
}
fn write_pty_max(v: &str) -> Result<(), FsError> {
    crate::devfs_pty::set_pty_limit(parse_dointvec_minmax(v, 0, i64::from(i32::MAX))? as i32)
}
fn read_pty_reserve() -> String {
    format!("{}\n", crate::devfs_pty::pty_reserve())
}
fn write_pty_reserve(v: &str) -> Result<(), FsError> {
    crate::devfs_pty::set_pty_reserve(parse_dointvec_minmax(v, 0, i64::from(i32::MAX))? as i32)
}
fn read_pty_nr() -> String {
    format!("{}\n", crate::devfs_pty::pty_nr())
}

// ── kernel.threads-max ───────────────────────────────────────────
//
// Linux `kernel/fork.c::sysctl_max_threads`: the file IS `max_threads`, the
// bound `copy_process` refuses at, read and written through
// `proc_dointvec_minmax` over `[1, MAX_THREADS]`. Its boot value is
// `set_max_threads`' RAM-derived count, not a constant.
fn read_threads_max() -> String {
    format!("{}\n", narf_scheduler::max_threads())
}
fn write_threads_max(v: &str) -> Result<(), FsError> {
    let n = parse_dointvec_minmax(v, 1, narf_scheduler::MAX_THREADS as i64)?;
    narf_scheduler::set_max_threads(n as usize).map_err(|_| FsError::InvalidData)
}

fn read_randomize_va_space() -> String {
    format!("{}\n", RANDOMIZE_VA_SPACE.load(Ordering::Relaxed))
}
fn write_randomize_va_space(v: &str) -> Result<(), FsError> {
    let n: u32 = v.parse().map_err(|_| FsError::InvalidData)?;
    if n > 2 {
        return Err(FsError::InvalidData);
    }
    RANDOMIZE_VA_SPACE.store(n, Ordering::Relaxed);
    Ok(())
}

fn read_seccomp_actions_avail() -> String {
    String::from("kill_process kill_thread trap errno user_notif trace log allow\n")
}
fn read_seccomp_actions_logged() -> String {
    String::from("kill_process kill_thread trap errno user_notif trace log\n")
}

/// `kernel.panic` (`panic_timeout`): the panic path reads it.
fn read_panic() -> String {
    format!("{}\n", narf_console::panic_timeout())
}
fn write_panic(v: &str) -> Result<(), FsError> {
    let n = parse_dointvec_minmax(v, i64::from(i32::MIN), i64::from(i32::MAX))?;
    narf_console::set_panic_timeout(n as i32);
    Ok(())
}

/// `kernel.panic_on_oops`. Every fatal exception panics here, whatever it says
/// (`narf_console::fatal_exception`).
fn read_panic_on_oops() -> String {
    format!("{}\n", narf_console::panic_on_oops())
}
fn write_panic_on_oops(v: &str) -> Result<(), FsError> {
    let n = parse_dointvec_minmax(v, i64::from(i32::MIN), i64::from(i32::MAX))?;
    narf_console::set_panic_on_oops(n as i32);
    Ok(())
}

/// `kernel.panic_print` (`sysctl_panic_print_handler`): what a panic prints
/// besides its report, by number.
fn read_panic_print() -> String {
    format!("{}\n", narf_console::panic_print())
}
fn write_panic_print(v: &str) -> Result<(), FsError> {
    let mask = parse_dointvec_minmax(v, 0, i64::MAX)?;
    narf_console::note_panic_print_deprecated();
    narf_console::set_panic_print(mask as u64);
    Ok(())
}

/// `kernel.panic_sys_info` (`sysctl_sys_info_handler`): the same mask by name.
fn read_panic_sys_info() -> String {
    format!(
        "{}\n",
        narf_console::SysInfoNames(narf_console::panic_print())
    )
}
fn write_panic_sys_info(v: &str) -> Result<(), FsError> {
    narf_console::set_panic_print(narf_console::parse_sys_info(v));
    Ok(())
}

/// `kernel.kernel_sys_info`: what counts while `panic_print` is 0.
fn read_kernel_sys_info() -> String {
    format!(
        "{}\n",
        narf_console::SysInfoNames(narf_console::default_sys_info())
    )
}
fn write_kernel_sys_info(v: &str) -> Result<(), FsError> {
    narf_console::set_default_sys_info(narf_console::parse_sys_info(v));
    Ok(())
}

/// The file of `LockupKnob::ALL[KNOB]` (`watchdog_sysctls`).
fn read_lockup<const KNOB: usize>() -> String {
    format!("{}\n", LOCKUP_CONFIG.get(LockupKnob::ALL[KNOB]))
}
fn write_lockup<const KNOB: usize>(v: &str) -> Result<(), FsError> {
    let knob = LockupKnob::ALL[KNOB];
    let value = parse_dointvec_minmax(v, 0, i64::from(knob.max()))?;
    LOCKUP_CONFIG.set(knob, value as u32);
    Ok(())
}
type LockupFile = (fn() -> String, fn(&str) -> Result<(), FsError>);
const LOCKUP_FILES: [LockupFile; LockupKnob::ALL.len()] = [
    (read_lockup::<0>, write_lockup::<0>),
    (read_lockup::<1>, write_lockup::<1>),
    (read_lockup::<2>, write_lockup::<2>),
    (read_lockup::<3>, write_lockup::<3>),
    (read_lockup::<4>, write_lockup::<4>),
    (read_lockup::<5>, write_lockup::<5>),
];

fn read_sched_rt_runtime_us() -> String {
    format!("{}\n", narf_scheduler::tunables::rt_runtime_us())
}
fn write_sched_rt_runtime_us(v: &str) -> Result<(), FsError> {
    let n: i64 = v.parse().map_err(|_| FsError::InvalidData)?;
    narf_scheduler::tunables::set_rt_runtime_us(n).map_err(rt_limit_error)
}

/// `sched_rt_handler`: -EBUSY if deadline tasks and servers have reserved more
/// than the new limit allows.
fn rt_limit_error(error: ParamError) -> FsError {
    match error {
        ParamError::Invalid => FsError::InvalidData,
        ParamError::Busy => FsError::Busy,
    }
}

fn read_sched_rt_period_us() -> String {
    format!("{}\n", narf_scheduler::tunables::rt_period_us())
}
fn write_sched_rt_period_us(v: &str) -> Result<(), FsError> {
    let n: u64 = v.parse().map_err(|_| FsError::InvalidData)?;
    narf_scheduler::tunables::set_rt_period_us(n).map_err(rt_limit_error)
}

fn read_sched_cfs_bandwidth_slice_us() -> String {
    format!("{}\n", narf_scheduler::tunables::cfs_bandwidth_slice_us())
}
fn write_sched_cfs_bandwidth_slice_us(v: &str) -> Result<(), FsError> {
    let n: u64 = v.parse().map_err(|_| FsError::InvalidData)?;
    if narf_scheduler::tunables::set_cfs_bandwidth_slice_us(n) {
        Ok(())
    } else {
        Err(FsError::InvalidData)
    }
}

/// `kernel.sched_util_clamp_min`, `_max` and `_min_rt_default`
/// (`sysctl_sched_uclamp_handler`): all three take a number up to 1024, and the
/// scheduler refuses a minimum above the maximum.
fn write_util_clamp(which: ClampSysctl, v: &str) -> Result<(), FsError> {
    let n = parse_dointvec_minmax(v, 0, i64::from(SCHED_CAPACITY_SCALE))?;
    if narf_scheduler::uclamp::set_sysctl(which, n as u32) {
        Ok(())
    } else {
        Err(FsError::InvalidData)
    }
}
fn read_util_clamp(which: ClampSysctl) -> String {
    format!("{}\n", narf_scheduler::uclamp::sysctl(which))
}
fn read_sched_util_clamp_min() -> String {
    read_util_clamp(ClampSysctl::Min)
}
fn write_sched_util_clamp_min(v: &str) -> Result<(), FsError> {
    write_util_clamp(ClampSysctl::Min, v)
}
fn read_sched_util_clamp_max() -> String {
    read_util_clamp(ClampSysctl::Max)
}
fn write_sched_util_clamp_max(v: &str) -> Result<(), FsError> {
    write_util_clamp(ClampSysctl::Max, v)
}
fn read_sched_util_clamp_min_rt_default() -> String {
    read_util_clamp(ClampSysctl::MinRtDefault)
}
fn write_sched_util_clamp_min_rt_default(v: &str) -> Result<(), FsError> {
    write_util_clamp(ClampSysctl::MinRtDefault, v)
}

/// `kernel.sched_energy_aware`. Empty on a machine that cannot place tasks by
/// energy (`sched_energy_aware_handler`).
fn read_sched_energy_aware() -> String {
    narf_scheduler::energy::energy_aware()
        .map_or(String::new(), |aware| format!("{}\n", u32::from(aware)))
}

/// `sched_energy_aware_handler`: a write needs `CAP_SYS_ADMIN`, then a machine
/// that can place tasks by energy (`EOPNOTSUPP`), then a 0 or a 1.
fn write_sched_energy_aware(v: &str) -> Result<(), FsError> {
    use narf_scheduler::energy::{energy_aware, set_energy_aware};
    if !crate::caller_capable(CAP_SYS_ADMIN) {
        return Err(FsError::OperationNotPermitted);
    }
    if energy_aware().is_none() {
        return Err(FsError::OperationNotSupported);
    }
    let aware = parse_dointvec_minmax(v, 0, 1)? != 0;
    set_energy_aware(aware).map_err(|_| FsError::OperationNotSupported)
}

// kernel/printk: "<console> <default> <minimum> <default_console>\n"
//
// The first field is LIVE: `syslog(2)`'s SYSLOG_ACTION_CONSOLE_{OFF,ON,LEVEL}
// write it, and a caller that set a level and then read this file back had
// to see its own value — a stub here would have made the two disagree about
// the same knob. The other three are the compile-time constants Linux also
// reports unchanged.
//
// NARF's console has no per-message level, so the value does not yet FILTER
// anything; see `narf_console::klog::console_loglevel`, which says so once
// rather than at each caller.
fn read_printk() -> String {
    alloc::format!(
        "{}\t{}\t{}\t{}\n",
        narf_console::klog::console_loglevel(),
        narf_console::klog::DEFAULT_MESSAGE_LOGLEVEL,
        narf_console::klog::MINIMUM_CONSOLE_LOGLEVEL,
        narf_console::klog::DEFAULT_CONSOLE_LOGLEVEL,
    )
}

// kernel/dmesg_restrict: NARF uses capability gating, not this sysctl.
// Return "1" (most-restrictive) read-only — matching the NARF security
// posture of exposing kernel addresses only to cap holders.
fn read_dmesg_restrict() -> String {
    String::from("1\n")
}

/// `kernel.kptr_restrict` (`lib/vsprintf.c::kptr_restrict`), consumed by
/// [`super::kallsyms::kallsyms_show_value`]:
///
/// * `0` — kernel addresses are shown to readers perf would trust
///   (`perf_event_paranoid <= 1`) and to `CAP_SYSLOG` holders;
/// * `1` — only to `CAP_SYSLOG` holders;
/// * `2` — to nobody: every address reads as zero.
///
/// The default is 0, Linux's compiled-in value (`lib/vsprintf.c`). With
/// `perf_event_paranoid` booting at 2 an ordinary reader sees zeros at 0 and
/// at 1 alike; they differ once an administrator lowers
/// `perf_event_paranoid` to let every user profile the kernel, and `perf`
/// then needs the addresses too.
pub(crate) static KPTR_RESTRICT: AtomicU32 = AtomicU32::new(KPTR_RESTRICT_DEFAULT);

/// Boot value of [`KPTR_RESTRICT`].
pub(crate) const KPTR_RESTRICT_DEFAULT: u32 = 0;

/// `CAP_SYS_ADMIN` (`include/uapi/linux/capability.h`).
const CAP_SYS_ADMIN: u32 = 21;

/// The live `kernel.kptr_restrict`.
pub fn kptr_restrict() -> u32 {
    KPTR_RESTRICT.load(Ordering::Acquire)
}

/// The live `kernel.perf_event_paranoid`.
pub fn perf_event_paranoid() -> i32 {
    PERF_EVENT_PARANOID.load(Ordering::Acquire)
}

/// Set `kernel.perf_event_paranoid`: -1 (no restriction) through 3, else
/// `EINVAL`.
pub fn set_perf_event_paranoid(n: i32) -> Result<(), FsError> {
    if !(-1..=3).contains(&n) {
        return Err(FsError::InvalidData);
    }
    PERF_EVENT_PARANOID.store(n, Ordering::Release);
    Ok(())
}

/// Boot value of `kernel.perf_event_mlock_kb`: Linux's
/// `sysctl_perf_event_mlock = 512 + (PAGE_SIZE / 1024)`, "minimum for 512 kiB
/// + 1 user control page" (`kernel/events/core.c`).
pub const PERF_EVENT_MLOCK_KB_DEFAULT: i32 = 512 + 4096 / 1024;

/// The live `kernel.perf_event_mlock_kb`: how many KiB of perf ring buffer
/// each user may have, for each online CPU, before the rest is charged to the
/// mapping process's pinned memory (`perf_mmap_calc_limits`). An int, as in
/// Linux: a negative value is accepted and, shifted and widened to an
/// unsigned long there, means no limit.
pub fn perf_event_mlock_kb() -> i32 {
    PERF_EVENT_MLOCK_KB.load(Ordering::Acquire)
}

/// Set `kernel.perf_event_mlock_kb`. Every int is accepted
/// (`proc_dointvec`).
pub fn set_perf_event_mlock_kb(kb: i32) {
    PERF_EVENT_MLOCK_KB.store(kb, Ordering::Release);
}

/// Boot value of `kernel.perf_event_max_stack` (`PERF_MAX_STACK_DEPTH`).
pub const PERF_EVENT_MAX_STACK_DEFAULT: i32 = 127;
/// Boot value of `kernel.perf_event_max_contexts_per_stack`
/// (`PERF_MAX_CONTEXTS_PER_STACK`).
pub const PERF_EVENT_MAX_CONTEXTS_DEFAULT: i32 = 8;

/// The limits of perf's call chains and the events they hold for
/// (`kernel/events/callchain.c`).
struct PerfCallchain {
    /// `nr_callchain_events`.
    events: usize,
    /// `sysctl_perf_event_max_stack`.
    max_stack: i32,
    /// `sysctl_perf_event_max_contexts_per_stack`.
    max_contexts: i32,
}

/// `callchain_mutex` and what it guards.
static PERF_CALLCHAIN: IrqSafeSpinLock<PerfCallchain> = IrqSafeSpinLock::new(PerfCallchain {
    events: 0,
    max_stack: PERF_EVENT_MAX_STACK_DEFAULT,
    max_contexts: PERF_EVENT_MAX_CONTEXTS_DEFAULT,
});

/// The live `kernel.perf_event_max_stack`: how many addresses a call chain
/// has at most, and what an event that names no limit gets.
pub fn perf_event_max_stack() -> i32 {
    PERF_CALLCHAIN.lock().max_stack
}

/// The live `kernel.perf_event_max_contexts_per_stack`: how many context
/// markers a call chain has at most.
pub fn perf_event_max_contexts_per_stack() -> i32 {
    PERF_CALLCHAIN.lock().max_contexts
}

/// An event that samples call chains (`get_callchain_buffers`,
/// `put_callchain_buffers` on drop). While there is one, neither limit can be
/// changed.
#[derive(Debug)]
pub struct PerfCallchainUser {
    max_contexts: i32,
}

impl PerfCallchainUser {
    /// For an event of up to `max_stack` addresses; `None` if the limit is
    /// lower, which `perf_event_open` reports as `EOVERFLOW`.
    pub fn new(max_stack: i32) -> Option<Self> {
        let mut callchain = PERF_CALLCHAIN.lock();
        if max_stack > callchain.max_stack {
            return None;
        }
        callchain.events += 1;
        Some(Self {
            max_contexts: callchain.max_contexts,
        })
    }

    /// `kernel.perf_event_max_contexts_per_stack`, for as long as this lives.
    pub fn max_contexts(&self) -> i32 {
        self.max_contexts
    }
}

impl Drop for PerfCallchainUser {
    fn drop(&mut self) {
        PERF_CALLCHAIN.lock().events -= 1;
    }
}

/// `perf_event_max_stack_handler`: the value is checked first, and a good one
/// is still refused, with `EBUSY`, while an event samples call chains.
fn write_perf_callchain_limit(
    v: &str,
    max: i64,
    limit: impl FnOnce(&mut PerfCallchain) -> &mut i32,
) -> Result<(), FsError> {
    let new = parse_dointvec_minmax(v, 0, max)?;
    let mut guard = PERF_CALLCHAIN.lock();
    let callchain: &mut PerfCallchain = &mut guard;
    if callchain.events != 0 {
        return Err(FsError::Busy);
    }
    *limit(callchain) = new as i32;
    Ok(())
}

fn read_perf_event_max_stack() -> String {
    format!("{}\n", perf_event_max_stack())
}
/// `extra1 = SYSCTL_ZERO`, `extra2 = &six_hundred_forty_kb`.
fn write_perf_event_max_stack(v: &str) -> Result<(), FsError> {
    write_perf_callchain_limit(v, 640 * 1024, |callchain| &mut callchain.max_stack)
}

fn read_perf_event_max_contexts_per_stack() -> String {
    format!("{}\n", perf_event_max_contexts_per_stack())
}
/// `extra1 = SYSCTL_ZERO`, `extra2 = SYSCTL_ONE_THOUSAND`.
fn write_perf_event_max_contexts_per_stack(v: &str) -> Result<(), FsError> {
    write_perf_callchain_limit(v, 1000, |callchain| &mut callchain.max_contexts)
}

fn read_kptr_restrict() -> String {
    format!("{}\n", kptr_restrict())
}

/// `proc_dointvec_minmax_sysadmin` with `extra1 = SYSCTL_ZERO`,
/// `extra2 = SYSCTL_TWO` (`kernel/printk/sysctl.c`): a write needs
/// `CAP_SYS_ADMIN` on top of the file's 0644 mode — the mode alone would let
/// any root-uid process that dropped its capabilities re-expose kernel
/// addresses — and a value outside 0..=2 is `EINVAL`.
fn write_kptr_restrict(v: &str) -> Result<(), FsError> {
    if !crate::caller_capable(CAP_SYS_ADMIN) {
        return Err(FsError::OperationNotPermitted);
    }
    let n: u32 = v.parse().map_err(|_| FsError::InvalidData)?;
    if n > 2 {
        return Err(FsError::InvalidData);
    }
    KPTR_RESTRICT.store(n, Ordering::Release);
    Ok(())
}

fn read_perf_event_paranoid() -> String {
    format!("{}\n", PERF_EVENT_PARANOID.load(Ordering::Relaxed))
}
fn write_perf_event_paranoid(v: &str) -> Result<(), FsError> {
    let n: i32 = v.parse().map_err(|_| FsError::InvalidData)?;
    // Linux accepts -1 (no restriction) through 3; NARF accepts same range.
    set_perf_event_paranoid(n)
}

/// `do_sysctl_args` for `sysctl.kernel.perf_event_paranoid=`,
/// `sysctl.kernel.perf_event_max_sample_rate=` and
/// `sysctl.kernel.perf_cpu_time_max_percent=` on the kernel command line, once
/// at boot. A value the file refuses changes nothing.
fn apply_boot_args() {
    static APPLIED: AtomicBool = AtomicBool::new(false);
    if APPLIED.swap(true, Ordering::AcqRel) {
        return;
    }
    if let Some(value) = narf_boot::args().value("sysctl.kernel.perf_event_paranoid") {
        let _ = write_perf_event_paranoid(value.trim());
    }
    if let Some(value) = narf_boot::args().value("sysctl.kernel.perf_event_max_sample_rate") {
        let _ = write_perf_event_max_sample_rate(value.trim());
    }
    if let Some(value) = narf_boot::args().value("sysctl.kernel.perf_cpu_time_max_percent") {
        let _ = write_perf_cpu_time_max_percent(value.trim());
    }
}

#[cfg(target_arch = "aarch64")]
fn read_perf_user_access() -> String {
    format!("{}\n", u32::from(narf_arch::aarch64::pmu::user_access()))
}
/// `armv8pmu_proc_user_access_handler` over `proc_dointvec_minmax`, 0 or 1.
#[cfg(target_arch = "aarch64")]
fn write_perf_user_access(v: &str) -> Result<(), FsError> {
    let enabled = parse_dointvec_minmax(v, 0, 1)? != 0;
    narf_arch::aarch64::pmu::set_user_access(enabled);
    Ok(())
}

fn read_perf_event_mlock_kb() -> String {
    format!("{}\n", perf_event_mlock_kb())
}
/// `proc_dointvec` over the int: anything that parses as one is stored.
fn write_perf_event_mlock_kb(v: &str) -> Result<(), FsError> {
    let kb = parse_dointvec_minmax(v, i64::from(i32::MIN), i64::from(i32::MAX))?;
    set_perf_event_mlock_kb(kb as i32);
    Ok(())
}

/// `perf_event_max_sample_rate_handler` (`kernel/events/core.c`). The rate
/// also falls by itself when the samples take too long
/// ([`narf_lib::perf_limits::sample_event_took`]).
fn read_perf_event_max_sample_rate() -> String {
    format!("{}\n", narf_lib::perf_limits::LIMITS.max_sample_rate())
}
/// A `proc_dointvec_minmax` from 1 (`SYSCTL_ONE`), refused with `EINVAL` while
/// `kernel.perf_cpu_time_max_percent` is 0 or 100.
fn write_perf_event_max_sample_rate(v: &str) -> Result<(), FsError> {
    let rate = parse_dointvec_minmax(v, 1, i64::from(i32::MAX))?;
    narf_lib::perf_limits::LIMITS
        .set_max_sample_rate(rate as i32)
        .map_err(|_| FsError::InvalidData)
}

fn read_perf_cpu_time_max_percent() -> String {
    format!("{}\n", narf_lib::perf_limits::LIMITS.cpu_time_max_percent())
}
/// `perf_cpu_time_max_percent_handler`: a `proc_dointvec_minmax` from 0 to 100,
/// either of which switches the throttle off, with Linux's warning.
fn write_perf_cpu_time_max_percent(v: &str) -> Result<(), FsError> {
    let percent = parse_dointvec_minmax(v, 0, 100)?;
    let throttle = narf_lib::perf_limits::LIMITS
        .set_cpu_time_max_percent(percent as i32)
        .map_err(|_| FsError::InvalidData)?;
    if !throttle {
        narf_console::klog!("perf: Dynamic interrupt throttling disabled, can hang your system!");
    }
    Ok(())
}

// kernel/modprobe: N/A on NARF (no module loader). Return empty string,
// read-only. Linux uses this path to exec the module loader; NARF has
// no execve yet and no module ABI. Consumers that check for empty treat
// it as "no modprobe binary" — correct.
fn read_modprobe() -> String {
    String::from("\n")
}

fn read_printk_devkmsg() -> String {
    ensure_defaults();
    format!("{}\n", PRINTK_DEVKMSG.lock().as_str())
}
fn write_printk_devkmsg(v: &str) -> Result<(), FsError> {
    if v.len() > 64 {
        return Err(FsError::InvalidData);
    }
    *PRINTK_DEVKMSG.lock() = ArenaString::copy_from_str(v);
    Ok(())
}

fn read_cap_last_cap() -> String {
    String::from("40\n")
}

/// `kernel/overflowuid` and `kernel/overflowgid` (`kernel/sys.c`): the id a
/// process sees for a uid/gid that has no mapping in its user namespace —
/// `DEFAULT_OVERFLOWUID` / `DEFAULT_OVERFLOWGID`, 65534. NARF's id-map
/// translation (`narf_userspace::namespaces::OVERFLOW_ID`) uses the same
/// fixed value.
///
/// bubblewrap reads both before anything else and exits if either is
/// missing ("Can't read /proc/sys/kernel/overflowuid"), which is how every
/// glycin image-loader sandbox — and so every GTK app decoding an SVG —
/// failed. LINUX-GAP: Linux lets root retune these (0..65535); here the
/// value is fixed, so the files do not accept writes.
fn read_overflow_id() -> String {
    String::from("65534\n")
}

fn read_core_pattern() -> String {
    ensure_defaults();
    format!("{}\n", CORE_PATTERN.lock().as_str())
}
fn write_core_pattern(v: &str) -> Result<(), FsError> {
    if v.len() > 128 {
        return Err(FsError::InvalidData);
    }
    *CORE_PATTERN.lock() = ArenaString::copy_from_str(v);
    Ok(())
}

/// Set `kernel.core_pattern`, as a write to the sysctl file does.
pub fn set_core_pattern(pattern: &str) -> Result<(), FsError> {
    write_core_pattern(pattern)
}

/// The live `kernel.core_pattern` (`fs/coredump.c::core_pattern`), as the
/// core dumper reads it: a file name template, or `|program args` /
/// `@socket` for a dump that never touches the crashing task's directory.
pub fn core_pattern() -> String {
    ensure_defaults();
    let pattern = CORE_PATTERN.lock();
    String::from(pattern.trim_end_matches('\n'))
}

/// `kernel.core_uses_pid`: append `.<pid>` to a core file name whose
/// pattern has no `%p`.
pub fn core_uses_pid() -> bool {
    CORE_USES_PID.load(Ordering::Relaxed) != 0
}

/// `kernel.core_pipe_limit`: how many crashes may dump to a pipe helper at
/// once; 0 is unlimited.
pub fn core_pipe_limit() -> u32 {
    CORE_PIPE_LIMIT.load(Ordering::Relaxed)
}

// `fs/coredump.c::coredump_sysctls`: core_uses_pid is a 0644
// `proc_dointvec`, core_pipe_limit a 0644 `proc_douintvec`.
fn read_core_uses_pid() -> String {
    format!("{}\n", CORE_USES_PID.load(Ordering::Relaxed))
}
fn write_core_uses_pid(v: &str) -> Result<(), FsError> {
    let n = parse_dointvec_minmax(v, i64::from(i32::MIN), i64::from(i32::MAX))?;
    CORE_USES_PID.store(n as i32, Ordering::Relaxed);
    Ok(())
}
fn read_core_pipe_limit() -> String {
    format!("{}\n", core_pipe_limit())
}
fn write_core_pipe_limit(v: &str) -> Result<(), FsError> {
    let n = parse_dointvec_minmax(v, 0, i64::from(u32::MAX))?;
    CORE_PIPE_LIMIT.store(n as u32, Ordering::Relaxed);
    Ok(())
}

/// Set `kernel.core_pipe_limit`, as a write to the sysctl file does.
pub fn set_core_pipe_limit(limit: u32) -> Result<(), FsError> {
    write_core_pipe_limit(&format!("{limit}"))
}

/// Linux `POWEROFF_CMD_PATH_LEN`: the buffer behind `kernel.poweroff_cmd`,
/// NUL included.
pub const POWEROFF_CMD_PATH_LEN: usize = 256;

/// The default `kernel.poweroff_cmd` (`kernel/reboot.c`).
pub const DEFAULT_POWEROFF_CMD: &str = "/sbin/poweroff";

/// `kernel.poweroff_cmd` — the command `orderly_poweroff` runs as a usermode
/// helper: `argv_split` on whitespace, argv[0] the program.
pub fn poweroff_cmd() -> String {
    POWEROFF_CMD.lock().as_ref().map_or_else(
        || String::from(DEFAULT_POWEROFF_CMD),
        |s| String::from(s.as_str()),
    )
}

/// Set `kernel.poweroff_cmd`, as a write to the sysctl file does.
pub fn set_poweroff_cmd(cmd: &str) -> Result<(), FsError> {
    write_poweroff_cmd(cmd)
}

fn read_poweroff_cmd() -> String {
    format!("{}\n", poweroff_cmd())
}

/// `proc_dostring` into a `POWEROFF_CMD_PATH_LEN` buffer: the value ends at
/// the first newline or NUL and is silently truncated to `maxlen - 1`
/// bytes. An empty value is stored as such: the helper then has no program
/// and fails, as Linux's `call_usermodehelper` does.
fn write_poweroff_cmd(v: &str) -> Result<(), FsError> {
    let end = v.find(['\n', '\0']).unwrap_or(v.len());
    let mut cut = end.min(POWEROFF_CMD_PATH_LEN - 1);
    while !v.is_char_boundary(cut) {
        cut -= 1;
    }
    *POWEROFF_CMD.lock() = Some(ArenaString::copy_from_str(&v[..cut]));
    Ok(())
}

// ── kernel/random/* ─────────────────────────────────────────────

// entropy_avail: the csprng pool's real state (#1026) — 4096 bits
// once seeded, 0 while unseeded, matching what getrandom(2) and
// /dev/random reads enforce. Userspace readiness checks (e.g. a
// "not yet ready" spin) now observe the truth on entropy-less
// hardware instead of a fabricated non-zero stub.
fn read_entropy_avail() -> String {
    format!("{}\n", crate::csprng::entropy_avail_bits())
}

fn read_poolsize() -> String {
    format!("{}\n", crate::csprng::POOL_BITS)
}

fn read_random_uuid() -> String {
    format!("{}\n", random_uuid())
}

fn read_boot_id() -> String {
    format!("{}\n", boot_id())
}

// ── Public registration ─────────────────────────────────────────

/// Register all `/proc/sys/kernel/*` entries. Call once at boot.
/// Idempotent — a second call replaces the old entries.
pub fn register_all() {
    // Initialise string defaults so reads before any write see a sane value.
    ensure_defaults();
    apply_boot_args();

    register_sysctl(SysctlEntry {
        path: "kernel/hostname",
        read: read_hostname,
        write: Some(write_hostname),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/ostype",
        read: read_ostype,
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/osrelease",
        read: read_osrelease,
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/version",
        read: read_version,
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/domainname",
        read: read_domainname,
        write: Some(write_domainname),
        perms: 0o644,
    });
    for (path, read, write) in [
        (
            "kernel/sem",
            read_ipc_sem as fn() -> String,
            write_ipc_sem as fn(&str) -> Result<(), FsError>,
        ),
        ("kernel/msgmax", read_ipc_msgmax, write_ipc_msgmax),
        ("kernel/msgmnb", read_ipc_msgmnb, write_ipc_msgmnb),
        ("kernel/msgmni", read_ipc_msgmni, write_ipc_msgmni),
        ("kernel/shmmax", read_ipc_shmmax, write_ipc_shmmax),
        ("kernel/shmall", read_ipc_shmall, write_ipc_shmall),
        ("kernel/shmmni", read_ipc_shmmni, write_ipc_shmmni),
        (
            "kernel/shm_rmid_forced",
            read_ipc_shm_rmid_forced,
            write_ipc_shm_rmid_forced,
        ),
    ] {
        register_sysctl(SysctlEntry {
            path,
            read,
            write: Some(write),
            perms: 0o644,
        });
    }
    register_sysctl(SysctlEntry {
        path: "kernel/pid_max",
        read: read_pid_max,
        write: Some(write_pid_max),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/ns_last_pid",
        read: read_ns_last_pid,
        write: Some(write_ns_last_pid),
        // Linux: 0666, "permissions are checked in the handler".
        perms: 0o666,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/pty/max",
        read: read_pty_max,
        write: Some(write_pty_max),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/pty/reserve",
        read: read_pty_reserve,
        write: Some(write_pty_reserve),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/pty/nr",
        read: read_pty_nr,
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/threads-max",
        read: read_threads_max,
        write: Some(write_threads_max),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/randomize_va_space",
        read: read_randomize_va_space,
        write: Some(write_randomize_va_space),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/seccomp/actions_avail",
        read: read_seccomp_actions_avail,
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/seccomp/actions_logged",
        read: read_seccomp_actions_logged,
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/panic",
        read: read_panic,
        write: Some(write_panic),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/panic_on_oops",
        read: read_panic_on_oops,
        write: Some(write_panic_on_oops),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/panic_print",
        read: read_panic_print,
        write: Some(write_panic_print),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/panic_sys_info",
        read: read_panic_sys_info,
        write: Some(write_panic_sys_info),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/kernel_sys_info",
        read: read_kernel_sys_info,
        write: Some(write_kernel_sys_info),
        perms: 0o644,
    });
    // Like Linux without `CONFIG_LOCKUP_DETECTOR`, a kernel without the
    // detectors has no files for them.
    if LOCKUP_CONFIG.is_built() {
        for (knob, (read, write)) in LockupKnob::ALL.into_iter().zip(LOCKUP_FILES) {
            register_sysctl(SysctlEntry {
                path: knob.path(),
                read,
                write: Some(write),
                perms: 0o644,
            });
        }
    }
    register_sysctl(SysctlEntry {
        path: "kernel/sched_rt_runtime_us",
        read: read_sched_rt_runtime_us,
        write: Some(write_sched_rt_runtime_us),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/sched_rt_period_us",
        read: read_sched_rt_period_us,
        write: Some(write_sched_rt_period_us),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/sched_cfs_bandwidth_slice_us",
        read: read_sched_cfs_bandwidth_slice_us,
        write: Some(write_sched_cfs_bandwidth_slice_us),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/sched_util_clamp_min",
        read: read_sched_util_clamp_min,
        write: Some(write_sched_util_clamp_min),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/sched_util_clamp_max",
        read: read_sched_util_clamp_max,
        write: Some(write_sched_util_clamp_max),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/sched_util_clamp_min_rt_default",
        read: read_sched_util_clamp_min_rt_default,
        write: Some(write_sched_util_clamp_min_rt_default),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/sched_energy_aware",
        read: read_sched_energy_aware,
        write: Some(write_sched_energy_aware),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/printk",
        read: read_printk,
        write: None,
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/printk_devkmsg",
        read: read_printk_devkmsg,
        write: Some(write_printk_devkmsg),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/overflowuid",
        read: read_overflow_id,
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/overflowgid",
        read: read_overflow_id,
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/cap_last_cap",
        read: read_cap_last_cap,
        write: None,
        perms: 0o444,
    });
    // `kernel/reboot.c::kern_reboot_table`: 0644 `proc_dostring`.
    register_sysctl(SysctlEntry {
        path: "kernel/poweroff_cmd",
        read: read_poweroff_cmd,
        write: Some(write_poweroff_cmd),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/core_pattern",
        read: read_core_pattern,
        write: Some(write_core_pattern),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/core_uses_pid",
        read: read_core_uses_pid,
        write: Some(write_core_uses_pid),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/core_pipe_limit",
        read: read_core_pipe_limit,
        write: Some(write_core_pipe_limit),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/dmesg_restrict",
        read: read_dmesg_restrict,
        write: None,
        perms: 0o444,
    });
    // `kernel/printk/sysctl.c`: 0644 `proc_dointvec_minmax_sysadmin`.
    register_sysctl(SysctlEntry {
        path: "kernel/kptr_restrict",
        read: read_kptr_restrict,
        write: Some(write_kptr_restrict),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/perf_event_paranoid",
        read: read_perf_event_paranoid,
        write: Some(write_perf_event_paranoid),
        perms: 0o644,
    });
    // `kernel/events/core.c::events_core_sysctl_table`: 0644 `proc_dointvec`.
    register_sysctl(SysctlEntry {
        path: "kernel/perf_event_mlock_kb",
        read: read_perf_event_mlock_kb,
        write: Some(write_perf_event_mlock_kb),
        perms: 0o644,
    });
    // `kernel/events/callchain.c::callchain_sysctl_table`.
    register_sysctl(SysctlEntry {
        path: "kernel/perf_event_max_stack",
        read: read_perf_event_max_stack,
        write: Some(write_perf_event_max_stack),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/perf_event_max_contexts_per_stack",
        read: read_perf_event_max_contexts_per_stack,
        write: Some(write_perf_event_max_contexts_per_stack),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/perf_event_max_sample_rate",
        read: read_perf_event_max_sample_rate,
        write: Some(write_perf_event_max_sample_rate),
        perms: 0o644,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/perf_cpu_time_max_percent",
        read: read_perf_cpu_time_max_percent,
        write: Some(write_perf_cpu_time_max_percent),
        perms: 0o644,
    });
    // drivers/perf/arm_pmuv3.c `armv8_pmu_sysctl_table`, registered with the
    // first PMU.
    #[cfg(target_arch = "aarch64")]
    if narf_arch::aarch64::pmu::pmus().next().is_some() {
        register_sysctl(SysctlEntry {
            path: "kernel/perf_user_access",
            read: read_perf_user_access,
            write: Some(write_perf_user_access),
            perms: 0o644,
        });
    }
    register_sysctl(SysctlEntry {
        path: "kernel/modprobe",
        read: read_modprobe,
        write: None,
        perms: 0o555,
    });
    // kernel/random/*
    register_sysctl(SysctlEntry {
        path: "kernel/random/poolsize",
        read: read_poolsize,
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/random/entropy_avail",
        read: read_entropy_avail,
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/random/uuid",
        read: read_random_uuid,
        write: None,
        perms: 0o444,
    });
    register_sysctl(SysctlEntry {
        path: "kernel/random/boot_id",
        read: read_boot_id,
        write: None,
        perms: 0o444,
    });
}

// ── Tests ────────────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

use super::{lookup_registry, ProcNodeSnapshot};

/// Inline lookup helper — look up a sys/kernel/* path directly.
fn lookup_sys(subpath: &str) -> Option<alloc::sync::Arc<dyn super::ProcFile>> {
    // Path under registry is "sys/kernel/..." so split by "/".
    let full = alloc::format!("sys/{}", subpath);
    let parts: alloc::vec::Vec<&str> = full.split('/').collect();
    match lookup_registry(&parts) {
        Some(ProcNodeSnapshot::File(f)) => Some(f),
        _ => None,
    }
}

fn read_sys(subpath: &str) -> Option<String> {
    let f = lookup_sys(subpath)?;
    let bytes = f.read();
    String::from_utf8(bytes).ok()
}

/// hostname reads back the boot default, "narf\n".
///
/// Isolation has to run through the file, not the static below it. Once the
/// UTS hooks are installed the key is backed by the calling task's UTS
/// namespace, so assigning `HOSTNAME` reaches a store the file no longer
/// reads -- this case used to do exactly that and passed only because
/// nothing else had changed the real one.
fn smoke_kernel_hostname_default() -> TestResult {
    register_all();
    if let Some(f) = lookup_sys("kernel/hostname") {
        let _ = f.write(b"narf\n");
    }
    *HOSTNAME.lock() = ArenaString::copy_from_str("narf");
    match read_sys("kernel/hostname") {
        Some(s) if s == "narf\n" => TestResult::Pass,
        Some(s) => {
            let _ = s;
            TestResult::Fail("hostname default mismatch")
        }
        None => TestResult::Fail("kernel/hostname not found"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_hostname_default
);

/// hostname write+read round-trip.
fn smoke_kernel_hostname_write_roundtrip() -> TestResult {
    register_all();
    let f = match lookup_sys("kernel/hostname") {
        Some(f) => f,
        None => return TestResult::Fail("kernel/hostname not found"),
    };
    let wrote = f.write(b"testhost\n");
    let val = read_sys("kernel/hostname");
    // Restore.
    *HOSTNAME.lock() = ArenaString::copy_from_str("narf");
    if wrote.is_err() {
        return TestResult::Fail("hostname write was REFUSED (uts-admin check)");
    }
    match val {
        Some(s) if s == "testhost\n" => TestResult::Pass,
        _ => TestResult::Fail("hostname write+read round-trip failed"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_hostname_write_roundtrip
);

/// ostype returns "NARF\n".
fn smoke_kernel_ostype_is_narf() -> TestResult {
    register_all();
    match read_sys("kernel/ostype") {
        Some(s) if s == "NARF\n" => TestResult::Pass,
        _ => TestResult::Fail("ostype is not NARF"),
    }
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_ostype_is_narf);

/// pid_max default parses as u32 ≥ 1.
fn smoke_kernel_pid_max_parse() -> TestResult {
    register_all();
    PID_MAX.store(32768, Ordering::Relaxed);
    match read_sys("kernel/pid_max") {
        Some(s) => match s.trim().parse::<u32>() {
            Ok(n) if n >= 1 => TestResult::Pass,
            _ => TestResult::Fail("pid_max not parseable as u32"),
        },
        None => TestResult::Fail("kernel/pid_max not found"),
    }
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_pid_max_parse);

/// pid_max is `proc_dointvec_minmax` over [RESERVED_PIDS + 1, PID_MAX_LIMIT]:
/// 300 and PID_MAX_LIMIT + 1 are EINVAL, both ends of the range are accepted.
fn smoke_kernel_pid_max_range() -> TestResult {
    register_all();
    let before = pid_max();
    let verdict = (|| {
        if !matches!(write_pid_max("300"), Err(FsError::InvalidData)) {
            return Err("pid_max 300 (below RESERVED_PIDS + 1) was accepted");
        }
        if !matches!(write_pid_max("4194305"), Err(FsError::InvalidData)) {
            return Err("pid_max above PID_MAX_LIMIT was accepted");
        }
        if write_pid_max("301").is_err() || pid_max() != 301 {
            return Err("pid_max 301 was refused");
        }
        if write_pid_max("4194304").is_err() || pid_max() != 4_194_304 {
            return Err("pid_max PID_MAX_LIMIT was refused");
        }
        Ok(())
    })();
    PID_MAX.store(before, Ordering::Relaxed);
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_pid_max_range);

/// ns_last_pid exists in every build and is 0666 as on Linux: the
/// capability check is the handler's, not the file mode's.
fn smoke_kernel_ns_last_pid_registered_0666() -> TestResult {
    register_all();
    match lookup_registry(&["sys", "kernel", "ns_last_pid"]) {
        Some(ProcNodeSnapshot::File(f)) if f.perms() == 0o666 && f.writable() => TestResult::Pass,
        Some(_) => TestResult::Fail("kernel/ns_last_pid is not a writable 0666 file"),
        None => TestResult::Fail("kernel/ns_last_pid not registered"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_ns_last_pid_registered_0666
);

/// randomize_va_space writable 0/1/2, rejects 3.
fn smoke_kernel_randomize_va_space_validation() -> TestResult {
    register_all();
    let f = match lookup_sys("kernel/randomize_va_space") {
        Some(f) => f,
        None => return TestResult::Fail("randomize_va_space not found"),
    };
    let ok0 = f.write(b"0\n").is_ok();
    let ok1 = f.write(b"1\n").is_ok();
    let ok2 = f.write(b"2\n").is_ok();
    let bad = matches!(f.write(b"3\n"), Err(FsError::InvalidData));
    // Restore.
    RANDOMIZE_VA_SPACE.store(2, Ordering::Relaxed);
    if ok0 && ok1 && ok2 && bad {
        TestResult::Pass
    } else {
        TestResult::Fail("randomize_va_space validation wrong")
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_randomize_va_space_validation
);

/// random/uuid has correct RFC-4122 dashes format.
fn smoke_kernel_random_uuid_format() -> TestResult {
    register_all();
    match read_sys("kernel/random/uuid") {
        Some(s) => {
            let u = s.trim();
            // xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx = 8+4+4+4+12 = 32 hex + 4 dashes = 36
            let parts: alloc::vec::Vec<&str> = u.split('-').collect();
            let ok = parts.len() == 5
                && parts[0].len() == 8
                && parts[1].len() == 4
                && parts[2].len() == 4
                && parts[3].len() == 4
                && parts[4].len() == 12;
            if ok {
                TestResult::Pass
            } else {
                TestResult::Fail("uuid format not RFC-4122")
            }
        }
        None => TestResult::Fail("kernel/random/uuid not found"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_random_uuid_format
);

/// Linux's compiled-in values: kptr_restrict boots at 0 and
/// perf_event_paranoid at 2, under which kernel addresses are for
/// `CAP_SYSLOG` holders. The files report the live values.
fn smoke_kernel_kptr_restrict_default_is_zero() -> TestResult {
    register_all();
    if KPTR_RESTRICT_DEFAULT != 0 || kptr_restrict() != KPTR_RESTRICT_DEFAULT {
        return TestResult::Fail("kptr_restrict did not boot at 0");
    }
    if PERF_EVENT_PARANOID_DEFAULT != 2 {
        return TestResult::Fail("perf_event_paranoid does not boot at 2");
    }
    match read_sys("kernel/kptr_restrict") {
        Some(s) if s == "0\n" => TestResult::Pass,
        _ => TestResult::Fail("kptr_restrict file does not read 0"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_kptr_restrict_default_is_zero
);

/// kptr_restrict is a real sysctl: 0644, CAP_SYS_ADMIN writes 0..=2 and the
/// file reads them back, 3 and junk are EINVAL, and a writer without
/// CAP_SYS_ADMIN gets EPERM and changes nothing
/// (`proc_dointvec_minmax_sysadmin`).
fn smoke_kernel_kptr_restrict_write_is_sysadmin_and_ranged() -> TestResult {
    register_all();
    let Some(f) = lookup_sys("kernel/kptr_restrict") else {
        return TestResult::Fail("kptr_restrict not found");
    };
    if f.perms() != 0o644 || !f.writable() {
        return TestResult::Fail("kptr_restrict is not a 0644 writable key");
    }
    struct Restore(Option<fn(u32) -> bool>);
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::__test_swap_caller_capable_hook(self.0);
            KPTR_RESTRICT.store(KPTR_RESTRICT_DEFAULT, Ordering::Release);
        }
    }
    let _restore = Restore(crate::__test_swap_caller_capable_hook(Some(|cap| {
        cap == CAP_SYS_ADMIN
    })));
    for v in [0u32, 1, 2] {
        if f.write(alloc::format!("{v}\n").as_bytes()).is_err() {
            return TestResult::Fail("CAP_SYS_ADMIN write of 0..=2 rejected");
        }
        if read_sys("kernel/kptr_restrict") != Some(alloc::format!("{v}\n")) {
            return TestResult::Fail("kptr_restrict does not read back the written value");
        }
    }
    for bad in [&b"3\n"[..], b"-1\n", b"x\n"] {
        if !matches!(f.write(bad), Err(FsError::InvalidData)) {
            return TestResult::Fail("out-of-range kptr_restrict not EINVAL");
        }
    }
    if kptr_restrict() != 2 {
        return TestResult::Fail("a rejected write changed kptr_restrict");
    }
    // Without CAP_SYS_ADMIN — whatever else the caller holds — EPERM.
    crate::__test_swap_caller_capable_hook(Some(|cap| cap != CAP_SYS_ADMIN));
    if !matches!(f.write(b"0\n"), Err(FsError::OperationNotPermitted)) {
        return TestResult::Fail("write without CAP_SYS_ADMIN not EPERM");
    }
    if kptr_restrict() != 2 {
        return TestResult::Fail("an unprivileged write changed kptr_restrict");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_kptr_restrict_write_is_sysadmin_and_ranged
);

/// modprobe returns "\n" (empty stub).
fn smoke_kernel_modprobe_empty_stub() -> TestResult {
    register_all();
    match read_sys("kernel/modprobe") {
        Some(s) if s == "\n" => TestResult::Pass,
        _ => TestResult::Fail("modprobe did not return empty stub"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_modprobe_empty_stub
);

/// ostype is read-only — write returns ReadOnly.
fn smoke_kernel_ostype_readonly_write() -> TestResult {
    register_all();
    let f = match lookup_sys("kernel/ostype") {
        Some(f) => f,
        None => return TestResult::Fail("ostype not found"),
    };
    match f.write(b"Linux\n") {
        Err(FsError::ReadOnly) => TestResult::Pass,
        _ => TestResult::Fail("ostype write did not return ReadOnly"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_ostype_readonly_write
);

/// boot_id is stable across two reads.
fn smoke_kernel_boot_id_stable() -> TestResult {
    register_all();
    let a = read_sys("kernel/random/boot_id");
    let b = read_sys("kernel/random/boot_id");
    match (a, b) {
        (Some(x), Some(y)) if x == y && !x.trim().is_empty() => TestResult::Pass,
        _ => TestResult::Fail("boot_id not stable across reads"),
    }
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_boot_id_stable);

/// uuid and boot_id come out of the CSPRNG pool and always answer: with the
/// pool put back to its unseeded state, reading either one gives a UUID, and
/// has seeded the pool where the CPU has an entropy source to seed it from.
fn smoke_kernel_random_uuids_come_from_the_pool() -> TestResult {
    use crate::csprng::{self, SeedClass};
    register_all();
    let saved = core::mem::take(&mut *BOOT_ID.lock());
    let verdict = (|| {
        for path in ["kernel/random/uuid", "kernel/random/boot_id"] {
            csprng::__test_unseed();
            match read_sys(path) {
                Some(line) if line.len() == 37 && line.ends_with('\n') => {}
                _ => return Err("a UUID was not handed out while the pool was unseeded"),
            }
            let seeded = csprng::is_seeded();
            csprng::init_csprng();
            let cpu_source = matches!(
                csprng::seed_class(),
                Some(SeedClass::SeedGrade | SeedClass::Conditioned)
            );
            if cpu_source && !seeded {
                return Err("a UUID was produced without the CSPRNG pool");
            }
        }
        Ok(())
    })();
    if !saved.is_empty() {
        *BOOT_ID.lock() = saved;
    }
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_random_uuids_come_from_the_pool
);

/// uuid generates two different values on consecutive reads.
fn smoke_kernel_uuid_unique_per_read() -> TestResult {
    register_all();
    let a = read_sys("kernel/random/uuid");
    let b = read_sys("kernel/random/uuid");
    match (a, b) {
        (Some(x), Some(y)) if x != y => TestResult::Pass,
        _ => TestResult::Fail("uuid returned the same value twice"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_uuid_unique_per_read
);

/// perf_event_paranoid is writable and rejects out-of-range.
fn smoke_kernel_perf_event_paranoid_validation() -> TestResult {
    register_all();
    let f = match lookup_sys("kernel/perf_event_paranoid") {
        Some(f) => f,
        None => return TestResult::Fail("perf_event_paranoid not found"),
    };
    let ok_minus1 = f.write(b"-1\n").is_ok();
    let ok_0 = f.write(b"0\n").is_ok();
    let ok_2 = f.write(b"2\n").is_ok();
    let ok_3 = f.write(b"3\n").is_ok();
    let bad_4 = matches!(f.write(b"4\n"), Err(FsError::InvalidData));
    // Restore.
    PERF_EVENT_PARANOID.store(PERF_EVENT_PARANOID_DEFAULT, Ordering::Relaxed);
    if ok_minus1 && ok_0 && ok_2 && ok_3 && bad_4 {
        TestResult::Pass
    } else {
        TestResult::Fail("perf_event_paranoid validation wrong")
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_perf_event_paranoid_validation
);

/// perf_user_access is there with an Arm PMU, boots at 0 and takes 0 and 1
/// only.
#[cfg(target_arch = "aarch64")]
fn smoke_kernel_perf_user_access() -> TestResult {
    use narf_arch::aarch64::pmu;
    register_all();
    let Some(file) = lookup_sys("kernel/perf_user_access") else {
        return if pmu::pmus().next().is_some() {
            TestResult::Fail("no perf_user_access although there is a PMU")
        } else {
            TestResult::Skip("no PMUv3")
        };
    };
    let before = pmu::user_access();
    let boot = read_sys("kernel/perf_user_access");
    let on = file.write(b"1\n").is_ok() && pmu::user_access();
    let shown = read_sys("kernel/perf_user_access");
    let refused = matches!(file.write(b"2\n"), Err(FsError::InvalidData))
        && matches!(file.write(b"-1\n"), Err(FsError::InvalidData))
        && pmu::user_access();
    let off = file.write(b"0\n").is_ok() && !pmu::user_access();
    pmu::set_user_access(before);
    if file.perms() != 0o644 || before || boot.as_deref() != Some("0\n") {
        return TestResult::Fail("perf_user_access does not boot as a 0644 file that reads 0");
    }
    if !on || shown.as_deref() != Some("1\n") || !off {
        return TestResult::Fail("perf_user_access does not take 1 and 0");
    }
    if !refused {
        return TestResult::Fail("perf_user_access takes other numbers than 0 and 1");
    }
    TestResult::Pass
}
#[cfg(target_arch = "aarch64")]
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_perf_user_access
);

/// perf_event_mlock_kb boots at Linux's 512 + PAGE_SIZE / 1024, is a 0644
/// `proc_dointvec` (any int, negative included, round-trips; text that is not
/// an int is EINVAL and changes nothing).
fn smoke_kernel_perf_event_mlock_kb() -> TestResult {
    register_all();
    let before = perf_event_mlock_kb();
    set_perf_event_mlock_kb(PERF_EVENT_MLOCK_KB_DEFAULT);
    let verdict = (|| {
        let f = lookup_sys("kernel/perf_event_mlock_kb").ok_or("perf_event_mlock_kb not found")?;
        if f.perms() != 0o644 || !f.writable() {
            return Err("perf_event_mlock_kb is not a writable 0644 file");
        }
        if read_sys("kernel/perf_event_mlock_kb").as_deref() != Some("516\n") {
            return Err("perf_event_mlock_kb does not read 516");
        }
        if f.write(b"2048\n").is_err() || perf_event_mlock_kb() != 2048 {
            return Err("perf_event_mlock_kb did not take 2048");
        }
        if f.write(b"-1\n").is_err()
            || read_sys("kernel/perf_event_mlock_kb").as_deref() != Some("-1\n")
        {
            return Err("perf_event_mlock_kb did not take -1");
        }
        if !matches!(f.write(b"lots\n"), Err(FsError::InvalidData)) || perf_event_mlock_kb() != -1 {
            return Err("perf_event_mlock_kb took text that is not an int");
        }
        if !matches!(f.write(b"2147483648\n"), Err(FsError::InvalidData)) {
            return Err("perf_event_mlock_kb took a value past INT_MAX");
        }
        Ok(())
    })();
    set_perf_event_mlock_kb(before);
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_perf_event_mlock_kb
);

/// perf_event_max_sample_rate and perf_cpu_time_max_percent are 0644 files
/// with Linux's bounds, and a share of 0 or 100 makes the rate read-only.
fn smoke_kernel_perf_sampling_limits() -> TestResult {
    use narf_lib::perf_limits::LIMITS;
    register_all();
    let (rate_before, percent_before) = (LIMITS.max_sample_rate(), LIMITS.cpu_time_max_percent());
    let verdict = (|| {
        let rate = lookup_sys("kernel/perf_event_max_sample_rate")
            .ok_or("perf_event_max_sample_rate not found")?;
        let percent = lookup_sys("kernel/perf_cpu_time_max_percent")
            .ok_or("perf_cpu_time_max_percent not found")?;
        if rate.perms() != 0o644
            || percent.perms() != 0o644
            || !rate.writable()
            || !percent.writable()
        {
            return Err("the perf sampling limits are not writable 0644 files");
        }
        if percent.write(b"25\n").is_err() || rate.write(b"50000\n").is_err() {
            return Err("a perf sampling limit refused a valid value");
        }
        if read_sys("kernel/perf_event_max_sample_rate").as_deref() != Some("50000\n")
            || read_sys("kernel/perf_cpu_time_max_percent").as_deref() != Some("25\n")
        {
            return Err("a perf sampling limit does not read back");
        }
        let refused = |file: &dyn super::ProcFile, text: &[u8]| {
            matches!(file.write(text), Err(FsError::InvalidData))
        };
        if !refused(&*rate, b"0\n")
            || !refused(&*rate, b"-1\n")
            || !refused(&*rate, b"2147483648\n")
            || !refused(&*percent, b"101\n")
            || !refused(&*percent, b"-1\n")
        {
            return Err("a perf sampling limit took a value out of its range");
        }
        for off in [b"0\n".as_slice(), b"100\n".as_slice()] {
            if percent.write(off).is_err() || !refused(&*rate, b"60000\n") {
                return Err("the sample rate could be written with the throttle off");
            }
        }
        if LIMITS.max_sample_rate() != 50_000 {
            return Err("a refused write changed the sample rate");
        }
        Ok(())
    })();
    let _ = LIMITS.set_cpu_time_max_percent(narf_lib::perf_limits::DEFAULT_CPU_TIME_MAX_PERCENT);
    let _ = LIMITS.set_max_sample_rate(rate_before);
    let _ = LIMITS.set_cpu_time_max_percent(percent_before);
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_perf_sampling_limits
);

/// The call-chain limits boot at 127 and 8, take 0 to 640 Ki and 0 to 1000,
/// and refuse a change with EBUSY, after the range check, while an event
/// samples call chains. An event over the limit is refused.
fn smoke_kernel_perf_callchain_limits() -> TestResult {
    register_all();
    if PERF_CALLCHAIN.lock().events != 0 {
        return TestResult::Skip("an event samples call chains");
    }
    let before = (perf_event_max_stack(), perf_event_max_contexts_per_stack());
    let verdict = (|| {
        if before
            != (
                PERF_EVENT_MAX_STACK_DEFAULT,
                PERF_EVENT_MAX_CONTEXTS_DEFAULT,
            )
        {
            return Err("the call-chain limits do not boot at 127 and 8");
        }
        for (path, top) in [
            ("kernel/perf_event_max_stack", 655_360),
            ("kernel/perf_event_max_contexts_per_stack", 1000),
        ] {
            let f = lookup_sys(path).ok_or("a call-chain limit is missing")?;
            if f.perms() != 0o644 || !f.writable() {
                return Err("a call-chain limit is not a writable 0644 file");
            }
            let over = format!("{}\n", top + 1);
            if !matches!(f.write(over.as_bytes()), Err(FsError::InvalidData))
                || !matches!(f.write(b"-1\n"), Err(FsError::InvalidData))
            {
                return Err("a call-chain limit took a value out of range");
            }
            let top = format!("{top}\n");
            if f.write(b"0\n").is_err()
                || f.write(top.as_bytes()).is_err()
                || read_sys(path).as_deref() != Some(top.as_str())
            {
                return Err("a call-chain limit did not take the ends of its range");
            }
            if f.write(b"5\n").is_err() {
                return Err("a call-chain limit did not take 5");
            }
            let user = PerfCallchainUser::new(5).ok_or("an event within the limit was refused")?;
            if !matches!(f.write(b"6\n"), Err(FsError::Busy))
                || !matches!(f.write(b"-1\n"), Err(FsError::InvalidData))
                || read_sys(path).as_deref() != Some("5\n")
            {
                return Err("a call-chain limit changed under an event");
            }
            if PerfCallchainUser::new(perf_event_max_stack() + 1).is_some() {
                return Err("an event over the limit was let in");
            }
            drop(user);
            if f.write(b"6\n").is_err() {
                return Err("a call-chain limit stayed busy after its last event");
            }
        }
        Ok(())
    })();
    {
        let mut callchain = PERF_CALLCHAIN.lock();
        (callchain.max_stack, callchain.max_contexts) = before;
    }
    match verdict {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_perf_callchain_limits
);

/// domainname reads back the boot default, "(none)\n".
///
/// Reset through the file, as `smoke_kernel_hostname_default` does: with the
/// UTS hooks installed the key reads the calling task's UTS namespace, which
/// a `setdomainname` smoke earlier in link order may have changed, so the
/// `DOMAINNAME` static alone does not restore what the file returns.
fn smoke_kernel_domainname_default() -> TestResult {
    register_all();
    if let Some(f) = lookup_sys("kernel/domainname") {
        let _ = f.write(b"(none)\n");
    }
    *DOMAINNAME.lock() = ArenaString::copy_from_str("(none)");
    match read_sys("kernel/domainname") {
        Some(s) if s == "(none)\n" => TestResult::Pass,
        _ => TestResult::Fail("kernel/domainname default mismatch"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_domainname_default
);

fn smoke_kernel_osrelease_format() -> TestResult {
    register_all();
    match read_sys("kernel/osrelease") {
        Some(s) if !s.trim().is_empty() => TestResult::Pass,
        _ => TestResult::Fail("kernel/osrelease missing or empty"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_osrelease_format
);

fn smoke_kernel_version_format() -> TestResult {
    register_all();
    match read_sys("kernel/version") {
        Some(s) if s.contains("NARF") && s.contains("SMP") => TestResult::Pass,
        _ => TestResult::Fail("kernel/version mismatch"),
    }
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_version_format);

fn smoke_kernel_threads_max_default() -> TestResult {
    register_all();
    match read_sys("kernel/threads-max") {
        Some(s) if s == format!("{}\n", narf_scheduler::max_threads()) => TestResult::Pass,
        _ => TestResult::Fail("kernel/threads-max mismatch"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_threads_max_default
);

/// `kernel.threads-max` is Linux's `max_threads` (`kernel/fork.c`): sized
/// at boot by `set_max_threads` so the tasks' kernel stacks take at most an
/// eighth of RAM, clamped to `[MIN_THREADS, MAX_THREADS]`; written through
/// `sysctl_max_threads`, which takes `[1, MAX_THREADS]`. (That
/// `copy_process` refuses at it is `verification/threads-max`.)
fn smoke_kernel_threads_max_is_ram_derived_and_writable() -> TestResult {
    const MAX_THREADS: u64 = 0x3fff_ffff;
    register_all();
    let stats = narf_memory::frame::stats();
    let pages = stats.total.saturating_sub(stats.reserved) as u64;
    let stack = narf_scheduler::stackful::DEFAULT_KERNEL_STACK_BYTES as u64;
    let expect = (pages * 4096 / (8 * stack)).clamp(20, MAX_THREADS);
    let Some(current) = read_sys("kernel/threads-max") else {
        return TestResult::Fail("kernel/threads-max not found");
    };
    if current.trim().parse::<u64>() != Ok(expect) {
        return TestResult::Fail("threads-max is not Linux's RAM-derived max_threads");
    }
    let write = |v: u64| {
        lookup_sys("kernel/threads-max")
            .is_some_and(|f| f.write(alloc::format!("{v}").as_bytes()).is_ok())
    };
    let restore = || {
        let _ = write(expect);
    };
    if write(0) {
        restore();
        return TestResult::Fail("threads-max accepted 0");
    }
    if write(MAX_THREADS + 1) {
        restore();
        return TestResult::Fail("threads-max accepted a value above MAX_THREADS");
    }
    // An in-range write reads back and is the bound fork admission uses:
    // one above the live task count still admits a task.
    let live = narf_scheduler::live_user_task_count() as u64;
    let written = write(live + 1)
        && read_sys("kernel/threads-max").map(|s| s.trim().parse::<u64>()) == Some(Ok(live + 1));
    let admitted = narf_scheduler::user_nproc_available();
    restore();
    if !written {
        return TestResult::Fail("threads-max did not read back an in-range write");
    }
    if !admitted {
        return TestResult::Fail("fork admission refused below threads-max");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel/threads-max",
    smoke_kernel_threads_max_is_ram_derived_and_writable
);

/// `kernel.panic` and `kernel.panic_on_oops` are `proc_dointvec` files over the
/// values the panic path reads: any int, and nothing else.
fn smoke_kernel_panic_sysctls() -> TestResult {
    register_all();
    let saved = (narf_console::panic_timeout(), narf_console::panic_on_oops());
    let write = |path: &str, v: &[u8]| lookup_sys(path).is_some_and(|f| f.write(v).is_ok());
    let r = (|| {
        narf_console::set_panic_timeout(0);
        narf_console::set_panic_on_oops(0);
        if read_sys("kernel/panic").as_deref() != Some("0\n")
            || read_sys("kernel/panic_on_oops").as_deref() != Some("0\n")
        {
            return Err("defaults are not 0");
        }
        if !write("kernel/panic", b"30\n")
            || narf_console::panic_timeout() != 30
            || !write("kernel/panic", b"-1")
            || narf_console::panic_timeout() != -1
        {
            return Err("a kernel.panic write did not reach the panic path");
        }
        if write("kernel/panic", b"4294967296") || write("kernel/panic", b"soon") {
            return Err("kernel.panic took a value that is no int");
        }
        if !write("kernel/panic_on_oops", b"1") || narf_console::panic_on_oops() != 1 {
            return Err("a kernel.panic_on_oops write did not stick");
        }
        if read_sys("kernel/panic").as_deref() != Some("-1\n") {
            return Err("kernel.panic does not read back");
        }
        Ok(())
    })();
    narf_console::set_panic_timeout(saved.0);
    narf_console::set_panic_on_oops(saved.1);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_panic_sysctls);

/// `kernel.panic_print` and `kernel.panic_sys_info` are one mask, by number and
/// by name, and `kernel.kernel_sys_info` is another.
fn smoke_kernel_sys_info_sysctls() -> TestResult {
    register_all();
    let saved = (
        narf_console::panic_print(),
        narf_console::default_sys_info(),
    );
    let write = |path: &str, v: &[u8]| lookup_sys(path).is_some_and(|f| f.write(v).is_ok());
    let r = (|| {
        if !write("kernel/panic_sys_info", b"tasks,mem\n")
            || narf_console::panic_print() != 3
            || read_sys("kernel/panic_print").as_deref() != Some("3\n")
        {
            return Err("names written to kernel.panic_sys_info did not reach the panic path");
        }
        if !write("kernel/panic_print", b"0x22\n")
            || read_sys("kernel/panic_sys_info").as_deref() != Some("mem\n")
        {
            return Err("kernel.panic_print is not the mask that kernel.panic_sys_info names");
        }
        if write("kernel/panic_print", b"-1") || narf_console::panic_print() != 0x22 {
            return Err("kernel.panic_print took a negative number");
        }
        if !write("kernel/kernel_sys_info", b"locks")
            || narf_console::default_sys_info() != 8
            || narf_console::panic_print() != 0x22
            || read_sys("kernel/kernel_sys_info").as_deref() != Some("locks\n")
        {
            return Err("kernel.kernel_sys_info is a mask of its own");
        }
        Ok(())
    })();
    narf_console::set_panic_print(saved.0);
    narf_console::set_default_sys_info(saved.1);
    match r {
        Ok(()) => TestResult::Pass,
        Err(e) => TestResult::Fail(e),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_sys_info_sysctls
);

/// The lockup detectors' files exist in a kernel that has the detectors, and
/// each one reads and writes its own setting, within its range.
fn smoke_kernel_lockup_sysctls() -> TestResult {
    register_all();
    let off = LOCKUP_CONFIG.get(LockupKnob::Watchdog) == 0;
    for (knob, (read, write)) in LockupKnob::ALL.into_iter().zip(LOCKUP_FILES) {
        if lookup_sys(knob.path()).is_some() != LOCKUP_CONFIG.is_built() {
            return TestResult::Fail("a detector's file does not follow the detector");
        }
        let saved = LOCKUP_CONFIG.get(knob);
        let shown = read() == format!("{saved}\n");
        let over = write(&format!("{}", u64::from(knob.max()) + 1)).is_err();
        let max = write(&format!("{}\n", knob.max())).is_ok()
            // A detector shows as off while `kernel.watchdog` is.
            && (off || LOCKUP_CONFIG.get(knob) == knob.max());
        LOCKUP_CONFIG.set(knob, saved);
        if !shown || !over || !max {
            return TestResult::Fail("a detector's file reads or takes the wrong values");
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_lockup_sysctls);

fn smoke_kernel_sched_rt_runtime_us_default() -> TestResult {
    register_all();
    narf_scheduler::tunables::__reset_rt_limits();
    match read_sys("kernel/sched_rt_runtime_us") {
        Some(s) if s == "1000000\n" => TestResult::Pass,
        _ => TestResult::Fail("kernel/sched_rt_runtime_us mismatch"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_sched_rt_runtime_us_default
);

fn smoke_kernel_sched_rt_period_us_default() -> TestResult {
    register_all();
    narf_scheduler::tunables::__reset_rt_limits();
    match read_sys("kernel/sched_rt_period_us") {
        Some(s) if s == "1000000\n" => TestResult::Pass,
        _ => TestResult::Fail("kernel/sched_rt_period_us mismatch"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_sched_rt_period_us_default
);

/// `sched_rt_handler`: what both files take, and that they do not go below what
/// is reserved. The deadline servers have 5% of every CPU.
fn smoke_kernel_sched_rt_limits_refuse() -> TestResult {
    use narf_scheduler::tunables::{__reset_rt_limits, rt_period_us, rt_runtime_us};
    __reset_rt_limits();
    let invalid = |result: Result<(), FsError>| result == Err(FsError::InvalidData);
    let refused = invalid(write_sched_rt_runtime_us("1000001"))
        && invalid(write_sched_rt_runtime_us("-2"))
        && invalid(write_sched_rt_period_us("0"))
        && invalid(write_sched_rt_period_us("999999"))
        && invalid(write_sched_rt_period_us("2147483648"));
    let busy = write_sched_rt_runtime_us("49999") == Err(FsError::Busy);
    let kept = (rt_period_us(), rt_runtime_us()) == (1_000_000, 1_000_000);
    let taken = write_sched_rt_runtime_us("50000").is_ok()
        && write_sched_rt_period_us("1000100") == Err(FsError::Busy)
        && write_sched_rt_runtime_us("-1").is_ok()
        && write_sched_rt_period_us("500000").is_ok()
        && (rt_period_us(), rt_runtime_us()) == (500_000, -1);
    __reset_rt_limits();
    if !refused || !kept {
        return TestResult::Fail("a value out of range was taken, or a refused one stayed");
    }
    if !busy {
        return TestResult::Fail("the limit went below what the servers have reserved");
    }
    if !taken {
        return TestResult::Fail("a value that leaves enough was refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_sched_rt_limits_refuse
);

/// `sched_cfs_bandwidth_slice_us`: 5000 unless set, and at least 1.
fn smoke_kernel_sched_cfs_bandwidth_slice_us() -> TestResult {
    use narf_scheduler::tunables;

    let restore = tunables::set_cfs_bandwidth_slice_us;
    register_all();
    let _ = restore(tunables::DEFAULT_CFS_BANDWIDTH_SLICE_US);
    let default = read_sys("kernel/sched_cfs_bandwidth_slice_us");
    let refused = write_sched_cfs_bandwidth_slice_us("0").is_err();
    let set = write_sched_cfs_bandwidth_slice_us("2500").is_ok();
    let after = read_sys("kernel/sched_cfs_bandwidth_slice_us");
    let _ = restore(tunables::DEFAULT_CFS_BANDWIDTH_SLICE_US);
    if default.as_deref() != Some("5000\n")
        || !refused
        || !set
        || after.as_deref() != Some("2500\n")
    {
        return TestResult::Fail("kernel/sched_cfs_bandwidth_slice_us mismatch");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_sched_cfs_bandwidth_slice_us
);

/// `sysctl_sched_uclamp_handler`: 1024 at boot, nothing above it, and no minimum
/// above the maximum. A write that is refused changes nothing.
fn smoke_kernel_sched_util_clamp() -> TestResult {
    register_all();
    narf_scheduler::uclamp::__test_reset();
    let all = || {
        ["min", "max", "min_rt_default"]
            .map(|name| read_sys(&format!("kernel/sched_util_clamp_{name}")).unwrap_or_default())
    };
    let boot = all();
    let refused = [
        write_sched_util_clamp_min("1025"),
        write_sched_util_clamp_max("1025"),
        write_sched_util_clamp_min_rt_default("1025"),
        write_sched_util_clamp_min("-1"),
        write_sched_util_clamp_min("much"),
        // The minimum is 1024.
        write_sched_util_clamp_max("512"),
    ];
    let unchanged = all() == boot;
    let unused = !narf_scheduler::uclamp::used();
    let taken = write_sched_util_clamp_min("100\n").is_ok()
        && write_sched_util_clamp_max("512\n").is_ok()
        && write_sched_util_clamp_min_rt_default("0x100").is_ok();
    let above = write_sched_util_clamp_min("513").is_err();
    let after = all();
    let used = narf_scheduler::uclamp::used();
    narf_scheduler::uclamp::__test_reset();
    if boot != ["1024\n", "1024\n", "1024\n"] {
        return TestResult::Fail("a utilisation clamp does not start at 1024");
    }
    if refused.iter().any(Result::is_ok) || !unchanged || !unused {
        return TestResult::Fail("a clamp out of range was taken, or a refused one did something");
    }
    if !taken || !above || after != ["100\n", "512\n", "256\n"] {
        return TestResult::Fail("the utilisation clamps do not read back as written");
    }
    if !used {
        return TestResult::Fail("a new clamp of the system does not count");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_sched_util_clamp
);

/// `sched_energy_aware`: empty and `EOPNOTSUPP` on a machine of equal CPUs. On
/// one of unequal CPUs whose governor follows the load, `CAP_SYS_ADMIN` turns
/// it off and on.
fn smoke_kernel_sched_energy_aware() -> TestResult {
    use narf_lib::cpumask::CpuMask;
    use narf_scheduler::cpu_capacity::{cpu_capacity, rebuild_sched_domains, set_cpu_capacity};
    use narf_scheduler::energy::Switches;

    register_all();
    let Some(f) = lookup_sys("kernel/sched_energy_aware") else {
        return TestResult::Fail("sched_energy_aware not found");
    };
    if f.perms() != 0o644 || !f.writable() {
        return TestResult::Fail("sched_energy_aware is not a 0644 writable key");
    }
    let cpus = narf_lib::smp::online_bitmap();
    if cpus.count() < 2 || narf_scheduler::current().smt_active() {
        return TestResult::Skip("needs two CPUs and no SMT");
    }
    struct Restore {
        hook: Option<fn(u32) -> bool>,
        switches: Switches,
        capacity: u32,
    }
    impl Drop for Restore {
        fn drop(&mut self) {
            crate::__test_swap_caller_capable_hook(self.hook);
            set_cpu_capacity(0, u64::from(self.capacity), 1024);
            rebuild_sched_domains();
            self.switches.__turn();
        }
    }
    let _restore = Restore {
        hook: crate::__test_swap_caller_capable_hook(Some(|cap| cap == CAP_SYS_ADMIN)),
        switches: Switches::__now(),
        capacity: cpu_capacity(0),
    };
    // No governor follows the load.
    let ready = Switches {
        aware: true,
        frequency_invariant: true,
        frequency_follows_load: cpus,
    };
    Switches {
        frequency_follows_load: CpuMask::new(),
        ..ready
    }
    .__turn();
    if read_sys("kernel/sched_energy_aware").as_deref() != Some("")
        || !matches!(f.write(b"1\n"), Err(FsError::OperationNotSupported))
        || !matches!(f.write(b"2\n"), Err(FsError::OperationNotSupported))
    {
        return TestResult::Fail("a machine that cannot do it has a value, or takes one");
    }
    set_cpu_capacity(0, 512, 1024);
    rebuild_sched_domains();
    ready.__turn();
    if read_sys("kernel/sched_energy_aware").as_deref() != Some("1\n") {
        return TestResult::Fail("it is not on where it can be");
    }
    for (value, shown) in [("0\n", "0\n"), ("1\n", "1\n"), ("0x0\n", "0\n")] {
        if f.write(value.as_bytes()).is_err()
            || read_sys("kernel/sched_energy_aware").as_deref() != Some(shown)
        {
            return TestResult::Fail("a 0 or a 1 does not read back");
        }
    }
    if [&b"2\n"[..], b"-1\n", b"x\n"]
        .iter()
        .any(|bad| !matches!(f.write(bad), Err(FsError::InvalidData)))
    {
        return TestResult::Fail("a value outside 0..=1 is not EINVAL");
    }
    crate::__test_swap_caller_capable_hook(Some(|cap| cap != CAP_SYS_ADMIN));
    if !matches!(f.write(b"1\n"), Err(FsError::OperationNotPermitted))
        || read_sys("kernel/sched_energy_aware").as_deref() != Some("0\n")
    {
        return TestResult::Fail("a write without CAP_SYS_ADMIN is not refused");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_sched_energy_aware
);

/// `kernel/printk` — four TAB-separated integers, the first of them live.
///
/// Two things were wrong with the stub this replaces. Sysctl arrays are
/// tab-separated (`kernel/sysctl.c:630` puts `\t` between elements and `\n`
/// after the last), not space-separated. And `4 4 1 7` was internally
/// inconsistent: fields 1 and 4 are both `CONSOLE_LOGLEVEL_DEFAULT` in
/// Linux, so they cannot differ.
///
/// The first field now tracks `syslog(2)`'s console-level actions, so a
/// caller that sets a level and reads this file back sees its own value
/// rather than a constant.
fn smoke_kernel_printk_default() -> TestResult {
    register_all();
    narf_console::klog::set_console_loglevel(narf_console::klog::DEFAULT_CONSOLE_LOGLEVEL);
    match read_sys("kernel/printk") {
        Some(s) if s == "7\t4\t1\t7\n" => {}
        _ => return TestResult::Fail("kernel/printk default mismatch"),
    }
    // The live half: the file must follow the knob, or the sysctl and
    // `syslog(2)` would disagree about the same value.
    narf_console::klog::set_console_loglevel(3);
    let live = read_sys("kernel/printk");
    narf_console::klog::set_console_loglevel(narf_console::klog::DEFAULT_CONSOLE_LOGLEVEL);
    match live {
        Some(s) if s == "3\t4\t1\t7\n" => TestResult::Pass,
        _ => TestResult::Fail("kernel/printk did not follow the console loglevel"),
    }
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_printk_default);

fn smoke_kernel_entropy_avail_default() -> TestResult {
    register_all();
    let Some(pool) = lookup_sys("kernel/random/poolsize") else {
        return TestResult::Fail("kernel/random/poolsize missing");
    };
    if read_sys("kernel/random/poolsize") != Some(format!("{}\n", crate::csprng::POOL_BITS))
        || pool.write(b"0\n").is_ok()
    {
        return TestResult::Fail("random pool capacity must be readable in bits and read-only");
    }
    match read_sys("kernel/random/entropy_avail") {
        Some(s)
            if s == format!("{}\n", crate::csprng::entropy_avail_bits())
                && matches!(s.as_str(), "0\n" | "4096\n") =>
        {
            TestResult::Pass
        }
        _ => TestResult::Fail("kernel/random/entropy_avail mismatch"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_entropy_avail_default
);

fn smoke_kernel_printk_devkmsg_rw() -> TestResult {
    register_all();
    let f = match lookup_sys("kernel/printk_devkmsg") {
        Some(f) => f,
        None => return TestResult::Fail("printk_devkmsg sysctl not found"),
    };
    if f.write(b"off\n").is_err() {
        return TestResult::Fail("write printk_devkmsg failed");
    }
    match read_sys("kernel/printk_devkmsg") {
        Some(s) if s == "off\n" => TestResult::Pass,
        _ => TestResult::Fail("printk_devkmsg readback mismatch"),
    }
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_printk_devkmsg_rw
);

fn smoke_kernel_cap_last_cap() -> TestResult {
    register_all();
    match read_sys("kernel/cap_last_cap") {
        Some(s) if s == "40\n" => TestResult::Pass,
        _ => TestResult::Fail("kernel/cap_last_cap mismatch"),
    }
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_cap_last_cap);

/// `cat /proc/sys/kernel/overflow{uid,gid}` on Linux: `65534`. bubblewrap's
/// `read_overflowids` loads both and dies on ENOENT or a value of 0.
fn smoke_kernel_overflow_ids() -> TestResult {
    register_all();
    for key in ["kernel/overflowuid", "kernel/overflowgid"] {
        match read_sys(key) {
            Some(s) if s == "65534\n" => {}
            Some(_) => return TestResult::Fail("kernel/overflow{uid,gid} is not 65534"),
            None => return TestResult::Fail("kernel/overflow{uid,gid} is missing"),
        }
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_overflow_ids);

fn smoke_kernel_core_pattern_rw() -> TestResult {
    register_all();
    let f = match lookup_sys("kernel/core_pattern") {
        Some(f) => f,
        None => return TestResult::Fail("core_pattern sysctl not found"),
    };
    if f.write(b"core.%p\n").is_err() {
        return TestResult::Fail("write core_pattern failed");
    }
    let read_back = read_sys("kernel/core_pattern");
    let parsed = core_pattern();
    // The pattern is live state the core dumper acts on: put the default
    // back so a later test's crash still dumps to `core`.
    let _ = f.write(b"core\n");
    if parsed != "core.%p" {
        return TestResult::Fail("core_pattern() does not report the written pattern");
    }
    match read_back {
        Some(s) if s == "core.%p\n" => TestResult::Pass,
        _ => TestResult::Fail("core_pattern readback mismatch"),
    }
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_core_pattern_rw);

/// `kernel.poweroff_cmd` (`kernel/reboot.c`): defaults to `/sbin/poweroff`,
/// reads back with a newline, and a write ends at the first newline.
fn smoke_kernel_poweroff_cmd_rw() -> TestResult {
    register_all();
    let Some(f) = lookup_sys("kernel/poweroff_cmd") else {
        return TestResult::Fail("poweroff_cmd sysctl not found");
    };
    let saved = poweroff_cmd();
    let default_read = read_sys("kernel/poweroff_cmd");
    let wrote = f.write(b"/usr/bin/systemctl poweroff\nignored").is_ok();
    let live = poweroff_cmd();
    let read_back = read_sys("kernel/poweroff_cmd");
    let _ = set_poweroff_cmd(&saved);
    if saved == DEFAULT_POWEROFF_CMD && default_read.as_deref() != Some("/sbin/poweroff\n") {
        return TestResult::Fail("poweroff_cmd default is not /sbin/poweroff");
    }
    if !wrote {
        return TestResult::Fail("write poweroff_cmd failed");
    }
    if live != "/usr/bin/systemctl poweroff"
        || read_back.as_deref() != Some("/usr/bin/systemctl poweroff\n")
    {
        return TestResult::Fail("poweroff_cmd did not store the first line of the write");
    }
    TestResult::Pass
}
kernel_test_in!("filesystem/procfs/sys_kernel", smoke_kernel_poweroff_cmd_rw);

/// systemd-sysctl writes both at boot (`50-coredump.conf`); a missing file
/// is a logged failure on every boot.
fn smoke_kernel_core_uses_pid_and_pipe_limit_rw() -> TestResult {
    register_all();
    let (Some(uses_pid), Some(pipe_limit)) = (
        lookup_sys("kernel/core_uses_pid"),
        lookup_sys("kernel/core_pipe_limit"),
    ) else {
        return TestResult::Fail("core_uses_pid / core_pipe_limit sysctl not found");
    };
    if uses_pid.write(b"1\n").is_err() || pipe_limit.write(b"16\n").is_err() {
        return TestResult::Fail("write of core_uses_pid / core_pipe_limit failed");
    }
    let read_back = read_sys("kernel/core_uses_pid").as_deref() == Some("1\n")
        && read_sys("kernel/core_pipe_limit").as_deref() == Some("16\n")
        && core_uses_pid()
        && core_pipe_limit() == 16;
    let rejects_negative = pipe_limit.write(b"-1\n").is_err();
    let _ = uses_pid.write(b"0\n");
    let _ = pipe_limit.write(b"0\n");
    if !read_back {
        return TestResult::Fail("core_uses_pid / core_pipe_limit readback mismatch");
    }
    if !rejects_negative {
        return TestResult::Fail("core_pipe_limit accepted a negative value");
    }
    TestResult::Pass
}
kernel_test_in!(
    "filesystem/procfs/sys_kernel",
    smoke_kernel_core_uses_pid_and_pipe_limit_rw
);
