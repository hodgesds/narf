// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `kexec_load(2)` / `kexec_file_load(2)` — NARF as the kexec
/// loader, general-purpose: the next image may be NARF or Linux
/// (issue #4008). Validation lives in `narf_boot::kexec` (pure,
/// host-tested); this handler is the syscall surface: capability,
/// user copies, errno mapping.
///
/// Linux order (`kernel/kexec.c::SYSCALL_DEFINE4(kexec_load)`):
/// `CAP_SYS_BOOT` first — an unprivileged caller gets `-EPERM`
/// even for a garbage request, exactly as `sys_reboot` — then
/// flags/segments (`-EINVAL`, with crash/preserve-context/
/// foreign-arch refused by name), then the user copy (`-EFAULT`).
///
/// LINUX-GAP: a validated load is not staged yet. Staging means
/// owning physical pages for the image + zero page outside the
/// allocator's reuse, and execute means AP parking, DMA/MSI
/// quiesce and the purgatory jump — the next slice. Until then a
/// well-formed load returns `-ENOSYS` naming the missing step, so
/// `kexec -l` fails visibly at load rather than appearing to stage
/// an image `reboot(LINUX_REBOOT_CMD_KEXEC)` cannot run. That is
/// the same answer a Linux without `CONFIG_KEXEC_CORE` gives,
/// with the validation Linux would have done first.
fn kexec_authorised() -> bool {
    // Same authority as reboot: CAP_SYS_BOOT over the caller's
    // active pid namespace's user namespace. A container owner
    // holding it over its own namespace still cannot kexec the
    // host — execute is refused by name for everyone today, and
    // the execute slice must re-check initial-namespace authority
    // the way `reboot_pid_ns` does before it jumps.
    #[cfg(feature = "container")]
    {
        let task = current_task_id();
        let pid_ns = crate::pid_ns::current_pid_ns(task);
        task_ns_capable(task, &pid_ns.owner_user_ns(), CAP_SYS_BOOT)
    }
    #[cfg(not(feature = "container"))]
    {
        capable(CAP_SYS_BOOT)
    }
}

fn refuse(ctx: &mut dyn TrapContext, error: narf_boot::kexec::KexecError) {
    use narf_boot::kexec::KexecError;
    match error {
        KexecError::Refused(refusal) => {
            use core::fmt::Write;
            let _ = writeln!(
                narf_console::Writer,
                "kexec: refused by name: {}",
                refusal.name()
            );
            ctx.set_return(errno_ret(ENOSYS));
        }
        KexecError::Invalid(_) => ctx.set_return(errno_ret(EINVAL)),
    }
}

pub(crate) fn sys_kexec_load(ctx: &mut dyn TrapContext) {
    use narf_boot::kexec::{validate_kexec_load, Segment, KEXEC_SEGMENT_MAX};
    let a = *ctx.args();
    if !kexec_authorised() {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    let entry = a.arg0;
    let nr_segments = a.arg1;
    let segments_ptr = a.arg2;
    let flags = a.arg3;
    if nr_segments == 0 || nr_segments > KEXEC_SEGMENT_MAX as u64 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // `struct kexec_segment` on 64-bit: buf, bufsz, mem, memsz —
    // four u64s, copied as bytes so no user pointer is ever
    // dereferenced as a kernel reference.
    let mut raw = [0u8; KEXEC_SEGMENT_MAX * 32];
    let raw_len = nr_segments as usize * 32;
    // SAFETY: copy_from_user range-validates and fault-guards.
    if unsafe { copy_from_user(&mut raw[..raw_len], segments_ptr) }.is_err() {
        ctx.set_return(errno_ret(EFAULT));
        return;
    }
    let mut segments = [Segment {
        buf: 0,
        bufsz: 0,
        mem: 0,
        memsz: 0,
    }; KEXEC_SEGMENT_MAX];
    for (i, chunk) in raw[..raw_len].chunks_exact(32).enumerate() {
        let word = |at: usize| u64::from_le_bytes(chunk[at..at + 8].try_into().unwrap());
        segments[i] = Segment {
            buf: word(0),
            bufsz: word(8),
            mem: word(16),
            memsz: word(24),
        };
    }
    match validate_kexec_load(entry, &segments[..nr_segments as usize], flags) {
        Ok(_plan) => refuse(
            ctx,
            narf_boot::kexec::KexecError::Refused(narf_boot::kexec::Refusal::ExecuteNotYet),
        ),
        Err(error) => refuse(ctx, error),
    }
}

pub(crate) fn sys_kexec_file_load(ctx: &mut dyn TrapContext) {
    use narf_boot::kexec::{KexecError, Refusal, KEXEC_FILE_ON_CRASH, KEXEC_FILE_UNLOAD};
    let a = *ctx.args();
    if !kexec_authorised() {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    let cmdline_len = a.arg2;
    let cmdline_ptr = a.arg3;
    let flags = a.arg4;
    if flags & KEXEC_FILE_ON_CRASH != 0 {
        refuse(ctx, KexecError::Refused(Refusal::CrashKernel));
        return;
    }
    if flags & KEXEC_FILE_UNLOAD != 0 {
        // Nothing is ever staged, so there is nothing to unload;
        // Linux succeeds unloading an empty slot. Keep that.
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    // The cmdline is bounded by the image's advertised
    // `cmdline_size` (2048 for NARF images); copy it checked so a
    // faulting pointer is -EFAULT and an over-long string is
    // -EINVAL at load, not truncated at boot. Reading the image
    // fd and validating its setup header is
    // `narf_boot::kexec::validate_kexec_file_load`, wired with the
    // staging slice that owns the image pages.
    if cmdline_len > 0 {
        match copy_user_cstr_checked(cmdline_ptr, narf_boot::kexec::ZERO_PAGE_SIZE) {
            Ok(cmdline) => {
                // cmdline_len counts the terminating NUL; a declared
                // length that cannot hold the string is malformed.
                if cmdline.len() as u64 + 1 > cmdline_len {
                    ctx.set_return(errno_ret(EINVAL));
                    return;
                }
            }
            Err(_) => {
                ctx.set_return(errno_ret(EFAULT));
                return;
            }
        }
    }
    refuse(ctx, KexecError::Refused(Refusal::ExecuteNotYet));
}
