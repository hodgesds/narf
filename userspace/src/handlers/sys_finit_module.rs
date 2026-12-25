// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_finit_module(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();

    // `may_init_module()` — `finit_module` shares the gate with
    // `init_module` (`kernel/module/main.c:3737`), and it comes before the
    // descriptor is even looked at, so an unprivileged caller cannot use this
    // to probe which fds are open.
    if !capable(CAP_SYS_MODULE) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }

    let fd = args.arg0 as u32;
    let params_ptr = args.arg1;
    // arg2 = flags — no NARF-specific flags are defined yet.
    // Read the file via the fd table.
    let task = current_task_id();
    let resolved = fd::with_table(task, |t| {
        let entry = t.get(fd)?;
        Some((entry.ops.clone(), t.offset(fd)?, t.description(fd)?))
    })
    .flatten();
    // `kernel_read_file` -> `deny_write_access`.
    let run = resolved.as_ref().map(|(ops, _, description)| {
        crate::fd::deny_write_access(ops, description.mount_reference().as_deref())
    });
    if let Some(Err(errno)) = run {
        ctx.set_return(errno_ret(errno));
        return;
    }
    let outcome = resolved.map(|(ops, mut offset, description)| {
        let mut accum = alloc::vec::Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = poll_blocking(ops.read(offset, &mut buf))
                .and_then(|r| r.ok())
                .unwrap_or(0);
            if n == 0 {
                break;
            }
            accum.extend_from_slice(&buf[..n]);
            offset = offset.saturating_add(n as u64);
            if accum.len() > (1 << 28) {
                return Err(());
            }
        }
        let _ = fd::with_table(task, |t| t.set_offset(fd, offset));
        description.accessed(&*ops);
        Ok(accum)
    });
    match outcome {
        Some(Ok(bytes)) => {
            let params = if params_ptr == 0 {
                alloc::string::String::new()
            } else {
                match copy_user_cstr_checked(params_ptr, 4096) {
                    Ok(params) => params,
                    Err(errno) => {
                        ctx.set_return(errno_ret(errno));
                        return;
                    }
                }
            };
            ctx.set_return(SyscallReturn::ok(init_module_result(
                narf_modules::syscalls::sys_finit_module_with_params(&bytes, &params),
            )));
        }
        _ => ctx.set_return(errno_ret(EBADF)),
    }
}
