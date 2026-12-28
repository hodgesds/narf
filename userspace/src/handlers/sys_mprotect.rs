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
    const PROT_WRITE: u32 = 0x2;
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
    // "If userspace did not allocate the pkey, do not let them use it here."
    let key = match key {
        -1 => None,
        key if as_ref.protection_keys().is_allocated(key) => Some(key as u8),
        _ => return ctx.set_return(errno_ret(EINVAL)),
    };
    // PROT_GROWSDOWN and PROT_GROWSUP extend the change to the end of a mapping that
    // grows.
    let start = match grows {
        0 => args.arg0,
        _ => match growable_start(&as_ref, grows == PROT_GROWSDOWN, args.arg0, end) {
            Ok(start) => start,
            Err(errno) => return ctx.set_return(errno_ret(errno)),
        },
    };
    let len = end - start;
    let watched = crate::perf_event::ProtectionChange::begin(&as_ref, start, len);
    let changed = change_in_order(&as_ref, start, end, prot, key);
    if let Some(watched) = watched {
        // Also after an error, up to which mappings may have changed.
        watched.finish(&as_ref);
    }
    // Protections changed under any recorded batch (#737
    // step 2), after an error too: the record must not restore pages under a
    // protection story it was not taken against. The batch
    // claim would re-derive current per-page protections
    // anyway — this drop is the prompt half of the discipline.
    crate::mapped_file::scrub_advice_range(as_ref.identity(), start, len);
    // `mprotect_fixup`: "Private VMA_LOCKED_BIT VMA becoming writable: trigger COW to
    // avoid major fault on access."
    if prot & PROT_WRITE != 0 {
        as_ref.finish_relocation_population(Some((start, end)));
    }
    match changed {
        Ok(()) => ctx.set_return(SyscallReturn::ok(0)),
        // e is the positive errno (ENOMEM for an unmapped range, EACCES for a
        // W^X denial / missing JIT cap); negate for the Linux ABI.
        Err(e) => ctx.set_return(errno_ret(e)),
    }
}

/// Where a request with `PROT_GROWSDOWN` begins: where the first mapping of
/// `[start, end)` does, which has to be one that grows down (`VM_GROWSDOWN`). No
/// mapping grows up (`VM_GROWSUP` is `VM_NONE` on x86 and arm64).
fn growable_start(as_ref: &AddressSpace, down: bool, start: u64, end: u64) -> Result<u64, i64> {
    let (base, len) = (VirtAddr::new(start), end - start);
    let regions = as_ref.regions_metadata_intersecting(base, len);
    let Some(first) = regions.first() else {
        // hugetlb mappings are not listed.
        let mapped = as_ref.range_any_mapped(base, len);
        return Err(if mapped { EINVAL } else { ENOMEM });
    };
    if !down && first.base.as_u64() > start {
        return Err(ENOMEM);
    }
    if !down || !first.perms.contains(RegionPerms::STACK_SEGMENT) {
        return Err(EINVAL);
    }
    Ok(first.base.as_u64())
}

/// The loop of `do_mprotect_pkey` over the mappings of `[start, end)`, for what they
/// have besides their flags in the address space. They change in address order, up to
/// the first error.
///
/// - "Does the application expect PROT_READ to imply PROT_EXEC" (`READ_IMPLIES_EXEC`):
///   each mapping gets it that may have it. One whose `VM_MAYEXEC` is clear (a file on
///   a noexec path, or a driver's that never admits `PROT_EXEC`) does not, where an
///   explicit `PROT_EXEC` is `EACCES`.
/// - A sealed mapping ends the call with `EPERM` (`mprotect_fixup`). Sealing exists to
///   guarantee that what is mapped at an address cannot be replaced, and mprotect is
///   one of the operations that could replace it.
fn change_in_order(
    as_ref: &Arc<AddressSpace>,
    start: u64,
    end: u64,
    prot: u32,
    key: Option<u8>,
) -> Result<(), i64> {
    const PROT_READ: u32 = 0x1;
    const PROT_EXEC: u32 = 0x4;
    let implied = prot & (PROT_READ | PROT_EXEC) == PROT_READ
        && current_personality() & READ_IMPLIES_EXEC != 0;
    let sealed = handler_sys_mseal::first_sealed(as_ref.identity(), start, end);
    let stop = sealed.unwrap_or(end);
    fn may_exec(region: &narf_memory::RegionMetadata) -> bool {
        region.perms.may(RegionPerms::EXEC)
    }
    // The access of the mapping at `at`, and where the next one with another begins.
    let access = |at: u64, stop: u64| {
        if !implied {
            return (prot, stop);
        }
        let regions = as_ref.regions_metadata_intersecting(VirtAddr::new(at), stop - at);
        let first = regions.first().is_none_or(may_exec);
        let next = regions.iter().find(|region| may_exec(region) != first);
        let prot = if first { prot | PROT_EXEC } else { prot };
        (prot, next.map_or(stop, |region| region.base.as_u64()))
    };
    let mut at = start;
    while at < stop {
        let (prot, to) = access(at, stop);
        mprotect_core(as_ref, VirtAddr::new(at), to - at, prot, key)?;
        at = to;
    }
    let Some(at) = sealed else {
        return Ok(());
    };
    // Whether it may have the access at all is asked before that.
    let (prot, _) = access(at, end);
    let (perms, _) = mprotect_perms(as_ref, prot, key);
    let old = as_ref.perms_intersecting(VirtAddr::new(at), 0x1000);
    let refused = old.first().is_some_and(|&old| {
        !old.may(perms) || mprotect_denies(current_task_id(), old, perms.prot_only())
    });
    Err(if refused { EACCES } else { EPERM })
}
