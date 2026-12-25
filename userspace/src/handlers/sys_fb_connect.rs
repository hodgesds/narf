// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// What a system call that this one makes for itself returned.
struct InnerCall<'a> {
    outer: &'a mut dyn TrapContext,
    ret: Option<SyscallReturn>,
}

impl TrapContext for InnerCall<'_> {
    fn args(&self) -> &SyscallArgs {
        self.outer.args()
    }

    fn set_return(&mut self, ret: SyscallReturn) {
        self.ret = Some(ret);
    }

    fn pending_return(&self) -> Option<SyscallReturn> {
        self.ret
    }

    crate::syscall::forward_trap_context!(outer);
}

/// Whether the caller may draw on the screen: with `CAP_SYS_ADMIN`, or if it can
/// open the framebuffer device to read and write, in its own mounts and with
/// everything else that an open is asked for. `None` if the open has to wait:
/// this call is then made again from the start.
fn may_draw(ctx: &mut dyn TrapContext) -> Option<bool> {
    if capable(CAP_SYS_ADMIN) {
        return Some(true);
    }
    let flags = crate::fd::O_RDWR | crate::fd::O_NONBLOCK;
    let Some((reservation, opened)) = fd::reserve_kept(current_task_id()) else {
        return Some(false);
    };
    let mut open = InnerCall {
        outer: ctx,
        ret: None,
    };
    open_impl_reserved(
        &mut open,
        alloc::string::String::from("/dev/fb0"),
        WalkStart::default(),
        u64::from(flags),
        0,
        0,
        0,
        reservation,
        0,
        0,
    );
    open.ret?;
    // Not by a descriptor number, which another thread may give to another
    // file: what is looked at is the file that was opened.
    let file = opened.lock().take();
    // Whatever else somebody may have put there: this is `FB_MAJOR`, 0.
    Some(file.is_some_and(|file| {
        file.ops.stat().mode.file_type == narf_filesystem::FileType::Special
            && file.ops.rdev() == narf_filesystem::devfs::linux_makedev(29, 0)
    }))
}

pub(crate) fn sys_fb_connect(ctx: &mut dyn TrapContext) {
    let scanout_id = ctx.args().arg0;
    let v = match fb_vtable() {
        Some(v) => v,
        None => {
            ctx.set_return(SyscallReturn::invalid_op());
            return;
        }
    };
    match may_draw(ctx) {
        Some(true) => {}
        Some(false) => {
            ctx.set_return(SyscallReturn::invalid_op());
            return;
        }
        None => return,
    }
    let h = (v.connect)(current_process_id(), scanout_id);
    if h == 0 {
        ctx.set_return(SyscallReturn::invalid_op());
    } else {
        // First active FB-handle takes ownership of the framebuffer
        // away from the kernel-side FB console so kernel prints
        // don't paint glyphs over the user's pixels. Last
        // disconnect restores it. Serial / UART output is
        // unaffected — Console::Writer fans out to the FB only
        // through the optional hook this swaps.
        fb_console_owner::on_connect();
        ctx.set_return(SyscallReturn::ok(h));
    }
}
