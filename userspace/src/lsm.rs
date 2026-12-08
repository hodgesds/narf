// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Batch 25 — generic LSM self-attribute syscalls (Linux 6.8):
//! `lsm_list_modules` / `lsm_get_self_attr` / `lsm_set_self_attr`.
//!
//! NARF's active security modules are the always-on capability checker and
//! (since batch 24) Landlock, so `lsm_list_modules` reports those two ids and
//! securityfs `lsm` lists the same two names ([`register_securityfs`]).
//! Neither exposes a per-process security *context* string — NARF has no
//! MAC label — so `lsm_get_self_attr(LSM_ATTR_CURRENT)` returns zero
//! attributes and `lsm_set_self_attr` is unsupported. That is the truthful
//! answer for NARF's security model, not a stub.

use crate::handlers::{copy_from_user, copy_to_user};
use crate::syscall::{SyscallReturn, TrapContext};

use crate::errno::{to_ret as err, *};

// LSM module ids (uapi/linux/lsm.h).
const LSM_ID_CAPABILITY: u64 = 100;
const LSM_ID_LANDLOCK: u64 = 110;
/// The security modules NARF actually runs, as Linux's `struct lsm_id`
/// (`id`, `name`), in `lsm_idlist` order: `capability` is
/// `LSM_ORDER_FIRST` (`security/lsm_init.c::lsm_order_parse`). One table
/// feeds both `lsm_list_modules(2)` and securityfs `lsm`, so the two can
/// not disagree.
const ACTIVE_MODULES: [(u64, &str); 2] = [
    (LSM_ID_CAPABILITY, "capability"),
    (LSM_ID_LANDLOCK, "landlock"),
];

/// `/sys/kernel/security/lsm`: the active module names joined by commas,
/// with no trailing newline (`security/inode.c::lsm_read`).
pub fn lsm_list() -> alloc::string::String {
    let mut out = alloc::string::String::new();
    for (i, (_, name)) in ACTIVE_MODULES.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(name);
    }
    out
}

/// Publish `lsm` in securityfs (`securityfs_init`'s
/// `securityfs_create_file("lsm", 0444, NULL, NULL, &lsm_ops)`). Safe to
/// repeat: a re-registration replaces the identical file.
pub fn register_securityfs() {
    let _ = narf_filesystem::securityfs::create_file(
        None,
        "lsm",
        narf_filesystem::securityfs::SecurityFsFile {
            mode: 0o444,
            read: alloc::sync::Arc::new(|offset, buf| {
                narf_filesystem::securityfs::read_from_buffer(lsm_list().as_bytes(), offset, buf)
            }),
            present: None,
        },
    );
}

/// `lsm_list_modules(ids, size, flags)` — list active LSM ids.
///
/// `size` is an in/out `size_t*`: in = buffer bytes available, out = bytes
/// required. Returns the module count, or `-E2BIG` (with `*size` set to the
/// required length) when the buffer is too small.
pub fn sys_lsm_list_modules(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let ids_ptr = a.arg0;
    let size_ptr = a.arg1;
    let flags = a.arg2;
    if flags != 0 {
        ctx.set_return(err(EINVAL));
        return;
    }
    let needed = (ACTIVE_MODULES.len() * 8) as u64;
    let mut szb = [0u8; 8];
    // SAFETY: copy_from_user range-validates the 8-byte size_t.
    if unsafe { copy_from_user(&mut szb, size_ptr) }.is_err() {
        ctx.set_return(err(EFAULT));
        return;
    }
    let avail = u64::from_ne_bytes(szb);
    // Always report the required length back.
    // SAFETY: range-validated by copy_to_user.
    if unsafe { copy_to_user(size_ptr, &needed.to_ne_bytes()) }.is_err() {
        ctx.set_return(err(EFAULT));
        return;
    }
    if avail < needed {
        ctx.set_return(err(E2BIG));
        return;
    }
    let mut buf = [0u8; ACTIVE_MODULES.len() * 8];
    for (i, (id, _)) in ACTIVE_MODULES.iter().enumerate() {
        buf[i * 8..i * 8 + 8].copy_from_slice(&id.to_ne_bytes());
    }
    // SAFETY: range-validated by copy_to_user.
    if unsafe { copy_to_user(ids_ptr, &buf) }.is_err() {
        ctx.set_return(err(EFAULT));
        return;
    }
    ctx.set_return(SyscallReturn::ok(ACTIVE_MODULES.len() as u64));
}

/// `lsm_get_self_attr(attr, ctx, size, flags)` — read a security attribute
/// of the calling task. NARF exposes no context-bearing LSM, so every
/// attribute yields zero `lsm_ctx` entries; `*size` is set to 0.
pub fn sys_lsm_get_self_attr(ctx: &mut dyn TrapContext) {
    let a = *ctx.args();
    let size_ptr = a.arg2;
    if size_ptr != 0 {
        // SAFETY: range-validated by copy_to_user.
        let _ = unsafe { copy_to_user(size_ptr, &0u64.to_ne_bytes()) };
    }
    ctx.set_return(SyscallReturn::ok(0));
}

/// `lsm_set_self_attr(attr, ctx, size, flags)` — set a security attribute.
/// NARF has no settable MAC context, so this is unsupported.
pub fn sys_lsm_set_self_attr(ctx: &mut dyn TrapContext) {
    ctx.set_return(err(EOPNOTSUPP));
}
