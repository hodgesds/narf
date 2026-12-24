// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

pub(crate) fn sys_fb_ring_map(ctx: &mut dyn TrapContext) {
    let handle = ctx.args().arg0;
    let v = match fb_vtable() {
        Some(v) => v,
        None => {
            ctx.set_return(SyscallReturn::invalid_op());
            return;
        }
    };
    // The frame is the framebuffer subsystem's, which counts the references
    // of its mappings: the page goes with the last of them and the connection.
    let mut base = None;
    let known = (v.ring_map)(current_process_id(), handle, &mut |phys| {
        base = handler_sys_shmem_map::map_shared_frames(4096, || {
            Some(alloc::vec![narf_memory::PhysAddr::new(phys)])
        });
    });
    match base {
        Some(base) if known => ctx.set_return(SyscallReturn::ok(base)),
        _ => ctx.set_return(SyscallReturn::invalid_op()),
    }
}
