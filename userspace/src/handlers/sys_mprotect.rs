// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// `mm/mprotect.c::do_mprotect_pkey` — argument validation, in Linux's order,
/// before any VMA is touched:
///
/// ```text
///     prot &= ~(PROT_GROWSDOWN|PROT_GROWSUP);
///     if (grows == (PROT_GROWSDOWN|PROT_GROWSUP)) return -EINVAL;
///     if (start & ~PAGE_MASK)                     return -EINVAL;
///     if (!len)                                   return 0;
///     len = PAGE_ALIGN(len);
///     end = start + len;
///     if (end <= start)                           return -ENOMEM;
///     if (!arch_validate_prot(prot, start))       return -EINVAL;
/// ```
///
/// `arch_validate_prot` is the generic one on x86_64/aarch64
/// (`include/linux/mman.h`): `(prot & ~(PROT_READ|PROT_WRITE|PROT_EXEC|
/// PROT_SEM)) == 0`.
///
/// The split matters to every allocator that mprotects: glibc's malloc grows
/// an arena by mprotecting the next slice of its PROT_NONE reservation and
/// retries with a fresh mmap only on **ENOMEM** ("that range is gone"); a
/// **EACCES** is a hard W^X/policy denial it must propagate; **EINVAL** means
/// its own arguments are malformed. Folding all three into one code (or into
/// the bare `-1` = EPERM this handler must never produce) turns a recoverable
/// arena miss into an abort, or an abort into an unbounded retry loop.
///
/// Two of these arms were previously silent rather than wrong: `len == 0` is a
/// **success** on Linux, and unknown `prot` bits are an **error** — NARF used
/// to reject the first and accept-and-ignore the second, so a caller passing
/// PROT_GROWSDOWN got a plain protection change with no diagnostic.
///
/// `prot` is declared `unsigned long` here but `int` in the syscall ABI, so
/// only the low 32 bits are the caller's request.
pub(crate) fn sys_mprotect(ctx: &mut dyn TrapContext) {
    do_mprotect_pkey(ctx, -1);
}

/// `mprotect`, and `pkey_mprotect` where `key` is not -1.
pub(crate) fn do_mprotect_pkey(ctx: &mut dyn TrapContext, key: i32) {
    let args = *ctx.args();
    // PROT_GROWSDOWN/PROT_GROWSUP extend the change to the ends of a growable
    // VMA. NARF has no growsdown VMA to extend, so they are stripped and the
    // request applies to the literal range — but "both at once" is still the
    // contradiction Linux rejects first.
    const PROT_SEM: u32 = 0x8;
    const PROT_GROWSDOWN: u32 = 0x0100_0000;
    const PROT_GROWSUP: u32 = 0x0200_0000;
    let prot = args.arg2 as u32;
    let grows = prot & (PROT_GROWSDOWN | PROT_GROWSUP);
    let prot = prot & !(PROT_GROWSDOWN | PROT_GROWSUP);
    if grows == PROT_GROWSDOWN | PROT_GROWSUP {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    if args.arg0 & 0xFFF != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    // `if (!len) return 0;` — a zero-length mprotect succeeds without looking
    // at the address at all, so it must not reach mprotect_core's "no
    // intersecting region" ENOMEM.
    if args.arg1 == 0 {
        ctx.set_return(SyscallReturn::ok(0));
        return;
    }
    // PAGE_ALIGN wraps to zero for a length in the last page of the address
    // space; Linux then catches it with `end <= start`. Both land on ENOMEM.
    let len = args.arg1.wrapping_add(0xFFF) & !0xFFF;
    let end = args.arg0.wrapping_add(len);
    if end <= args.arg0 {
        ctx.set_return(errno_ret(ENOMEM));
        return;
    }
    // arch_validate_prot: PROT_SEM is accepted and has no NARF effect; any
    // other bit is a request NARF would otherwise honour only partially.
    if prot & !(0b111 | PROT_SEM) != 0 {
        ctx.set_return(errno_ret(EINVAL));
        return;
    }
    let as_ref = match current_address_space() {
        Some(a) => a,
        None => {
            ctx.set_return(no_address_space());
            return;
        }
    };
    // `do_mprotect_pkey`:
    //
    // ```text
    // const bool rier = (current->personality & READ_IMPLIES_EXEC) &&
    //                   (prot & PROT_READ);
    // ...
    // /* Does the application expect PROT_READ to imply PROT_EXEC */
    // if (rier && (vma->vm_flags & VM_MAYEXEC))
    //         prot |= PROT_EXEC;
    // ```
    //
    // A mapping whose `VM_MAYEXEC` is clear (a file on a noexec path, or a
    // driver's that never admits `PROT_EXEC`) gets no implied `PROT_EXEC`,
    // where an explicit one is `EACCES`. NARF applies one protection to the
    // whole range, so the implied bit is added only when every mapping in it
    // may execute.
    const PROT_READ: u32 = 0x1;
    const PROT_EXEC: u32 = 0x4;
    let prot = if prot & PROT_READ != 0
        && prot & PROT_EXEC == 0
        && current_personality() & READ_IMPLIES_EXEC != 0
        && (as_ref
            .perms_intersecting(VirtAddr::new(args.arg0), len)
            .iter())
        .all(|perms| perms.may(RegionPerms::EXEC))
    {
        prot | PROT_EXEC
    } else {
        prot
    };
    // "If userspace did not allocate the pkey, do not let them use it here."
    let key = match key {
        -1 => None,
        key if as_ref.protection_keys().is_allocated(key) => Some(key as u8),
        _ => return ctx.set_return(errno_ret(EINVAL)),
    };
    // `mm/mprotect.c::mprotect_fixup`: a sealed range refuses this outright. Sealing exists to
    // guarantee that what is mapped at an address cannot be replaced, and
    // mprotect is one of the operations that could replace it.
    if handler_sys_mseal::range_is_sealed(as_ref.identity(), args.arg0, len) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }
    let base = VirtAddr::new(args.arg0);
    let watched = crate::perf_event::ProtectionChange::begin(&as_ref, args.arg0, len);
    let changed = mprotect_core(&as_ref, base, len, prot, key);
    if let Some(watched) = watched {
        // Also after an error, up to which mappings may have changed.
        watched.finish(&as_ref);
    }
    match changed {
        Ok(()) => {
            // Protections changed under any recorded batch (#737
            // step 2): the record must not restore pages under a
            // protection story it was not taken against. The batch
            // claim would re-derive current per-page protections
            // anyway — this drop is the prompt half of the discipline.
            crate::mapped_file::scrub_advice_range(as_ref.identity(), args.arg0, len);
            ctx.set_return(SyscallReturn::ok(0));
        }
        // e is the positive errno (ENOMEM for an unmapped range, EACCES for a
        // W^X denial / missing JIT cap); negate for the Linux ABI.
        Err(e) => ctx.set_return(errno_ret(e)),
    }
}
