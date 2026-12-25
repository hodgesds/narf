// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

const LINUX_REBOOT_MAGIC1: u64 = 0xfee1_dead;
const MAGIC2: u64 = 672_274_793; // 0x28121969
const MAGIC2A: u64 = 0x0512_1996;
const MAGIC2B: u64 = 0x1604_1998;
const MAGIC2C: u64 = 0x2011_2000;
const CMD_RESTART: u64 = 0x0123_4567;
const CMD_HALT: u64 = 0xcdef_0123;
const CMD_POWER_OFF: u64 = 0x4321_fedc;
const CMD_RESTART2: u64 = 0xa1b2_c3d4;
const CMD_CAD_ON: u64 = 0x89ab_cdef;
const CMD_CAD_OFF: u64 = 0;
const CMD_KEXEC: u64 = 0x4558_4543; // LINUX_REBOOT_CMD_KEXEC
const CMD_SW_SUSPEND: u64 = 0xd000_fce2;

/// `kernel/reboot.c::SYSCALL_DEFINE4(reboot, int, magic1, int, magic2,
/// unsigned int, cmd, void __user *, arg)`.
///
/// ```text
/// /* We only trust the superuser with rebooting the system. */
/// if (!ns_capable(pid_ns->user_ns, CAP_SYS_BOOT))
///         return -EPERM;
/// /* For safety, we require "magic" arguments. */
/// if (magic1 != LINUX_REBOOT_MAGIC1 || (magic2 != ...))
///         return -EINVAL;
/// ret = reboot_pid_ns(pid_ns, cmd);
/// if (ret) return ret;
/// ```
///
/// The capability check comes FIRST — before the magic numbers, so an
/// unprivileged caller gets -EPERM even for a garbage request — and this
/// handler had no capability check at all. Its note said "everything runs
/// root today, matching the rest of the surface", which stopped being true
/// as the surface grew its own checks (`sys_settimeofday`'s CAP_SYS_TIME,
/// `sys_vhangup`'s CAP_SYS_TTY_CONFIG, `sys_syslog`'s CAP_SYSLOG, module
/// load/unload's CAP_SYS_MODULE). Any task could power the machine off.
///
/// The magic pair is still what it is in Linux: a guard against a stray
/// syscall with garbage arguments landing on the power-off path, which is
/// why it is checked and why it is checked second.
///
/// RESTART goes through narf-power's FADT/CF9 reset; POWER_OFF and HALT both
/// enter ACPI S5 (NARF has no "halted but powered" CPU parking state worth
/// distinguishing — Linux's own `poweroff_fallback_to_halt` folds the pair
/// the other way when it cannot power off). The Ctrl-Alt-Del commands decide
/// what [`ctrl_alt_del`] does.
///
/// Neither syncs: "reboot doesn't sync: do that yourself before calling
/// this". The caller (systemd-shutdown, the `reboot` binary) has synced and
/// unmounted or remounted read-only; the kernel only shuts the devices down
/// (`kernel_restart` / `kernel_power_off` → `device_shutdown`).
///
/// `LINUX_REBOOT_CMD_KEXEC` (#4274): the execute core
/// (`narf_boot::kexec_execute`: staging ledger, AP-park and
/// DMA/MSI/IOMMU quiesce accounting, firmware verdict,
/// sequencer) is merged, but the seams that park CPUs, write
/// config space, tear down IOMMUs and jump are not wired, and
/// no image can be staged yet (`kexec_load` refuses
/// `ExecuteNotYet` by name). Execute therefore refuses by
/// the same name here — `-ENOSYS`, logged — rather than
/// `-EINVAL` as if the command were unknown: `kexec-tools`
/// and systemd-shutdown can tell "understood, not yet" from
/// a garbage command. Authority is already settled above:
/// CAP_SYS_BOOT first, magics second, and `reboot_pid_ns`
/// has answered child-namespace callers with `-EINVAL`
/// before this match, so a container can never reach the
/// host kexec path (initial-namespace authority, #4274.2).
/// No jump is claimed; QEMU/P14s validation remains owed.
///
/// LINUX-GAP: `LINUX_REBOOT_CMD_SW_SUSPEND` is -EINVAL, as on
/// a Linux built without CONFIG_HIBERNATION: NARF has no
/// hibernation image writer, and its sleep states —
/// suspend-to-RAM (S3) and suspend-to-idle, both in
/// `narf_power` — are requested via `/sys/power/state`, not
/// via reboot(2).
pub(crate) fn sys_reboot(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();

    // `ns_capable(task_active_pid_ns(current)->user_ns, CAP_SYS_BOOT)` —
    // authority over the pid namespace being rebooted, which for a task in
    // the initial namespace is authority over the host.
    #[cfg(feature = "container")]
    let authorised = {
        let task = current_task_id();
        let pid_ns = crate::pid_ns::current_pid_ns(task);
        task_ns_capable(task, &pid_ns.owner_user_ns(), CAP_SYS_BOOT)
    };
    #[cfg(not(feature = "container"))]
    let authorised = capable(CAP_SYS_BOOT);
    if !authorised {
        ctx.set_return(errno_ret(EPERM));
        return;
    }

    // Linux truncates the magics to 32 bits before comparing (glibc
    // sign-extends LINUX_REBOOT_MAGIC1 through the int prototype).
    let magic1 = a.arg0 as u32 as u64;
    let magic2 = a.arg1 as u32 as u64;
    if magic1 != LINUX_REBOOT_MAGIC1 || !matches!(magic2, MAGIC2 | MAGIC2A | MAGIC2B | MAGIC2C) {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let cmd = a.arg2 as u32 as u64;

    // `reboot_pid_ns`: a task in a CHILD pid namespace never reboots the
    // machine. It kills its namespace's init and exits instead — a
    // container asking to shut down shuts the container down.
    #[cfg(feature = "container")]
    if reboot_pid_ns(ctx, cmd) {
        return;
    }

    match cmd {
        CMD_CAD_ON | CMD_CAD_OFF => {
            CTRL_ALT_DEL.store(i32::from(cmd == CMD_CAD_ON), Ordering::Release);
            ctx.set_return(SyscallReturn::ok(0));
        }
        CMD_RESTART => restart(),
        // `strncpy_from_user(&buffer[0], arg, sizeof(buffer) - 1)` then
        // `kernel_restart(buffer)`: the string names the restart mode for
        // the arch/firmware hook. A faulting `arg` is -EFAULT — the one
        // errno this command adds over RESTART. NARF's reset path takes no
        // mode argument, so the name is reported and the reset is the same
        // one RESTART performs.
        CMD_RESTART2 => {
            let cmd_str = match copy_user_cstr_checked(a.arg3, 256) {
                Ok(s) => s,
                Err(_) => {
                    ctx.set_return(errno_ret(EFAULT));
                    return;
                }
            };
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "reboot: Restarting system with command '{}'",
                cmd_str
            );
            narf_power::system::reboot();
        }
        CMD_POWER_OFF | CMD_HALT => {
            use core::fmt::Write;
            let _ = writeln!(narf_console::Writer, "reboot: Power down");
            narf_power::system::power_off();
        }
        CMD_KEXEC => {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "kexec: refused by name: {}",
                narf_boot::kexec::Refusal::ExecuteNotYet.name()
            );
            ctx.set_return(errno_ret(ENOSYS));
        }
        // LINUX-GAP: SW_SUSPEND is -EINVAL (see module docs).
        CMD_SW_SUSPEND => ctx.set_return(errno_ret(EINVAL)),
        _ => ctx.set_return(errno_ret(EINVAL)),
    }
}

/// `kernel_restart(NULL)`.
fn restart() -> ! {
    use core::fmt::Write;
    let _ = writeln!(narf_console::Writer, "reboot: Restarting system");
    narf_power::system::reboot()
}

/// `C_A_D`, `/proc/sys/kernel/ctrl-alt-del`: unless it is 0, Ctrl+Alt+Del
/// restarts the machine. 1 until init asks for the signal instead
/// (`LINUX_REBOOT_CMD_CAD_OFF`).
static CTRL_ALT_DEL: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(1);

/// `cad_pid`, `/proc/sys/kernel/cad_pid`: the process that gets the signal, by its
/// number in the root pid namespace. [`CAD_PID_GONE`] is set once it has been
/// reaped, so that a later process with that number does not get the signal.
static CAD_PID: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(INIT_PID);
const CAD_PID_GONE: u64 = 1 << 63;

/// `kern_reboot_table`: the two files above.
pub(crate) fn install_ctrl_alt_del() {
    use narf_filesystem::procfs::sys::{register_sysctl, SysctlEntry};
    narf_filesystem::console_tty::install_ctrl_alt_del_hook(ctrl_alt_del);
    register_sysctl(SysctlEntry {
        path: "kernel/ctrl-alt-del",
        read: || alloc::format!("{}\n", CTRL_ALT_DEL.load(Ordering::Acquire)),
        write: Some(|v| {
            CTRL_ALT_DEL.store(parse_int(v)?, Ordering::Release);
            Ok(())
        }),
        perms: 0o644,
    });
    // `proc_do_cad_pid`: the number as the caller's pid namespace has it.
    register_sysctl(SysctlEntry {
        path: "kernel/cad_pid",
        read: || {
            let pid = CAD_PID.load(Ordering::Acquire) & !CAD_PID_GONE;
            alloc::format!("{}\n", report_pid_to(current_task_id(), pid))
        },
        write: Some(|v| {
            let pid = u64::try_from(parse_int(v)?)
                .ok()
                .and_then(|nr| accept_pid_from(current_task_id(), nr))
                .filter(|&pid| pid_to_task_raw(pid).is_some())
                .ok_or(narf_filesystem::FsError::NoSuchProcess)?;
            CAD_PID.store(pid, Ordering::Release);
            // It may have been reaped since it was looked up.
            if pid_to_task_raw(pid).is_none() {
                cad_pid_released(pid);
            }
            Ok(())
        }),
        perms: 0o600,
    });
}

/// `proc_dointvec` for one `int`.
fn parse_int(v: &str) -> Result<i32, narf_filesystem::FsError> {
    narf_filesystem::procfs::sys_kernel::parse_dointvec_minmax(
        v,
        i64::from(i32::MIN),
        i64::from(i32::MAX),
    )
    .map(|n| n as i32)
}

/// `free_pid`: the number may name another process from now on.
pub(crate) fn cad_pid_released(pid: u64) {
    let _ = CAD_PID.compare_exchange(
        pid,
        pid | CAD_PID_GONE,
        Ordering::AcqRel,
        Ordering::Acquire,
    );
}

/// `ctrl_alt_del`: the keys were pressed on a virtual terminal. Restart the
/// machine, or send init (or what `cad_pid` names) SIGINT (`kill_cad_pid`), which
/// systemd takes for a wish to shut down in order and restart.
fn ctrl_alt_del() {
    const SIGINT: u32 = 2;
    /// `schedule_work` queues `cad_work` once, however often the keys repeat.
    static RESTARTS: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if CTRL_ALT_DEL.load(Ordering::Acquire) != 0 {
        // `cad_work`: the devices are shut down, which may sleep.
        if !RESTARTS.swap(true, Ordering::AcqRel) {
            narf_scheduler::spawn_stackful(async {
                restart();
            });
        }
    } else {
        let pid = CAD_PID.load(Ordering::Acquire);
        if pid & CAD_PID_GONE == 0 {
            kill_process(pid, SIGINT, GroupSigInfo::Kernel);
        }
    }
}

/// `kernel/pid_namespace.c::reboot_pid_ns()`.
///
/// ```text
/// if (pid_ns == &init_pid_ns)
///         return 0;
/// switch (cmd) {
/// case LINUX_REBOOT_CMD_RESTART2:
/// case LINUX_REBOOT_CMD_RESTART:    pid_ns->reboot = SIGHUP;  break;
/// case LINUX_REBOOT_CMD_POWER_OFF:
/// case LINUX_REBOOT_CMD_HALT:       pid_ns->reboot = SIGINT;  break;
/// default:                          return -EINVAL;
/// }
/// send_sig(SIGKILL, pid_ns->child_reaper, 1);
/// do_exit(0);
/// ```
///
/// Returns `true` when the call was answered here — the caller must not fall
/// through to the machine-wide path. `false` means the caller is in the
/// initial namespace and the reboot is the real one.
///
/// This is the other half of the privilege story: `ns_capable` grants
/// authority over the namespace, and a container owner can legitimately hold
/// CAP_SYS_BOOT in its own user namespace, so without this the namespace
/// check would be a way to power off the HOST.
///
/// [`zap_pid_ns_processes`] reports the signal in `pid_ns->reboot` as the end of
/// the namespace's init to whoever waits for it. That is how a supervisor outside
/// learns that the container asked to restart, or to stop.
#[cfg(feature = "container")]
fn reboot_pid_ns(ctx: &mut dyn TrapContext, cmd: u64) -> bool {
    const SIGKILL: u32 = 9;

    let pid_ns = crate::pid_ns::current_pid_ns(current_task_id());
    if pid_ns.id() == crate::pid_ns::initial_pid_ns().id() {
        return false;
    }
    // Only the four shutdown commands mean anything to a namespace: the
    // Ctrl-Alt-Del toggles and the kexec/suspend commands are machine-wide,
    // so inside a namespace they are -EINVAL rather than silent successes.
    if !matches!(cmd, CMD_RESTART | CMD_RESTART2 | CMD_POWER_OFF | CMD_HALT) {
        ctx.set_return(errno_ret(EINVAL));
        return true;
    }
    const SIGHUP: u32 = 1;
    const SIGINT: u32 = 2;
    let reboot = if matches!(cmd, CMD_RESTART | CMD_RESTART2) {
        SIGHUP
    } else {
        SIGINT
    };
    pid_ns.reboot.store(reboot, Ordering::Release);
    // `pid_ns->child_reaper` — pid 1 as the namespace numbers it.
    if let Some(init_pid) = pid_ns.inner_to_outer(1) {
        kill_process(init_pid, SIGKILL, GroupSigInfo::Kernel);
    }
    // `do_exit(0)`: this thread, with exit code 0 — not the reboot magic
    // that sits in arg0.
    let mut exit_ctx = ReshapeArgs {
        inner: ctx,
        args: SyscallArgs {
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        },
    };
    sys_exit_task(&mut exit_ctx);
    true
}
