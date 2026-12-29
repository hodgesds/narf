// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Linux syscall ABI conformance — mem group, audit pass 2.
//!
//! Additional branch coverage for the mem-family handlers that
//! `abi_mem_tests.rs` leaves untested: the *second* `set_return` arms
//! (writeback paths, EFAULT on a bad out-pointer), boundary values
//! (iovcnt/count exactly at the cap, the high pkey index), the alternate
//! error branch (a valid-range-but-unallocated pkey, unknown mlockall
//! flag bits), and the resource-exhaustion arm (pkey ENOSPC). No case
//! here duplicates one already pinned in `abi_mem_tests.rs`.
//!
//! Same harness invariant as pass 1: the ABI harness installs no per-task
//! AddressSpace, so any handler that reaches `current_address_space()`
//! takes the `None` arm. Every test below is therefore chosen to land on
//! a branch that fires BEFORE the AS lookup (validation / side-table /
//! out-pointer writeback) so the asserted return is genuinely reachable.
use crate::abi_test_support::*;

// ── Mlockall (151) — unknown flag bits ───────────────────────────────
// abi_mem_tests pins flags==0 → EINVAL and MCL_CURRENT → no-AS InvalidOp.
// The OTHER EINVAL trigger is a non-zero flag word with a bit outside
// {CURRENT,FUTURE,ONFAULT}; that second condition of the same `if` is a
// distinct input class and still fires before the AS lookup.

fn smoke_abi_mem2_mlockall_unknown_bit_neg() -> TestResult {
    with_setup(|| {
        // 0x8 is above MCL_ONFAULT(4) and not CURRENT/FUTURE → -EINVAL.
        match call(Syscall::Mlockall.raw(), a0(0x8)) {
            Some(v) if v == EINVAL => Ok(()),
            Some(_) => Err("mlockall with an unknown flag bit should be -EINVAL"),
            None => Err("mlockall(unknown-bit) should be Ok(-EINVAL), not InvalidOp"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_mlockall_unknown_bit_neg);

// ── Mbind (237) — MPOL_DEFAULT removes the binding ───────────────────
// abi_mem_tests covers MPOL_BIND (stores), a bad mode, and an unaligned
// addr. MPOL_DEFAULT(0) is valid + aligned but takes the `if (mode &
// !FLAGS) != 0` FALSE arm (the range is dropped, not pushed) and still
// returns 0 — a separate code path.

fn smoke_abi_mem2_mbind_default_pos() -> TestResult {
    with_setup(|| {
        // addr=0x2000 (aligned), len=0x1000, mode=MPOL_DEFAULT(0), nodemask=0.
        match call(Syscall::Mbind.raw(), a3(0x2000, 0x1000, 0, 0)) {
            Some(0) => Ok(()),
            Some(_) => Err("mbind(MPOL_DEFAULT) should return 0"),
            None => Err("mbind(MPOL_DEFAULT) returned non-Ok status"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_mbind_default_pos);

// ── SetMempolicy (238) — non-default mode + nodemask read ────────────
// abi_mem_tests covers MPOL_DEFAULT(0)/null-mask and a bad mode. Here:
// a valid non-default mode (MPOL_BIND) WITH a non-null nodemask pointer,
// which takes the `if a.arg1 != 0` read_user_u64 arm before storing.

fn smoke_abi_mem2_set_mempolicy_bind_nodemask_pos() -> TestResult {
    with_setup(|| {
        // mode=MPOL_BIND(2), nodemask=&mask (node 0 selected).
        let mask: u64 = 0x1;
        let args = a2(2, &mask as *const u64 as u64, 64);
        match call(Syscall::SetMempolicy.raw(), args) {
            Some(0) => Ok(()),
            Some(_) => Err("set_mempolicy(BIND, nodemask) should return 0"),
            None => Err("set_mempolicy(BIND, nodemask) returned non-Ok status"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_set_mempolicy_bind_nodemask_pos
);

// ── SetMempolicy (238) — Linux UAPI mode-flag boundary ───────────────
// `mpol_mode_valid` masks MPOL_MODE_FLAGS (bits 15 and 14) before the
// range check, so a mode carrying MPOL_F_STATIC_NODES with a low value still
// validates. mode = MPOL_F_STATIC_NODES | MPOL_INTERLEAVE(3) → valid.

fn smoke_abi_mem2_set_mempolicy_flagged_mode_pos() -> TestResult {
    with_setup(|| {
        // 0x8000 (MPOL_F_STATIC_NODES) | 3 (INTERLEAVE).
        let mask = 1u64;
        match call(
            Syscall::SetMempolicy.raw(),
            a2(0x8003, &mask as *const u64 as u64, 64),
        ) {
            Some(0) => Ok(()),
            Some(_) => Err("set_mempolicy(STATIC_NODES|INTERLEAVE) should return 0"),
            None => Err("set_mempolicy(flagged mode) returned non-Ok status"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_set_mempolicy_flagged_mode_pos);

fn smoke_abi_mem2_relative_nodes_tracks_cpuset() -> TestResult {
    if narf_memory::node_total(1) == 0 {
        return TestResult::Skip("requires a second online NUMA node");
    }
    with_setup(|| {
        let task = crate::handlers::current_task_id();
        narf_scheduler::set_task_mems_allowed(task, 0b10);
        let mask = 1u64; // relative ordinal 0 => first allowed node => node 1
        let set = call(
            Syscall::SetMempolicy.raw(),
            a2(0x4003, &mask as *const u64 as u64, 64),
        );
        let mut node = -1i32;
        let get = call(
            Syscall::GetMempolicy.raw(),
            SyscallArgs {
                arg0: &mut node as *mut i32 as u64,
                arg4: 1, // MPOL_F_NODE
                ..a0(0)
            },
        );
        narf_scheduler::clear_task_mems_allowed(task);
        if set == Some(0) && get == Some(0) && node == 1 {
            Ok(())
        } else {
            Err("relative node ordinal did not map into cpuset.mems")
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_relative_nodes_tracks_cpuset);

// ── GetMempolicy (239) — mode-pointer writeback ──────────────────────
// abi_mem_tests covers MPOL_F_MEMS_ALLOWED and the null-everything
// default query. Here we exercise the `mode_ptr != 0` writeback arm
// (no MEMS_ALLOWED, no F_NODE): it writes the in-force mode (DEFAULT=0)
// as an i32 into *mode_ptr and returns 0. Verifies the second
// set_return path plus the actual written value.

fn smoke_abi_mem2_get_mempolicy_mode_writeback_pos() -> TestResult {
    with_setup(|| {
        // Prime the per-task policy to MPOL_BIND(2) so the writeback is
        // observably non-zero (and distinct from the uninitialised case).
        let mask = 1u64;
        if call(
            Syscall::SetMempolicy.raw(),
            a2(2, &mask as *const u64 as u64, 64),
        ) != Some(0)
        {
            return Err("set_mempolicy precondition failed");
        }
        let mut mode_out = [0xFFu8; 4];
        // mode_ptr=&out, nodemask=0, maxnode=0, addr=0, flags=0.
        let args = SyscallArgs {
            arg0: mode_out.as_mut_ptr() as u64,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 0,
            arg5: 0,
        };
        match call(Syscall::GetMempolicy.raw(), args) {
            Some(0) => {
                if i32::from_le_bytes(mode_out) == 2 {
                    Ok(())
                } else {
                    Err("get_mempolicy should write the in-force mode (BIND=2)")
                }
            }
            Some(_) => Err("get_mempolicy(mode writeback) should return 0"),
            None => Err("get_mempolicy(mode writeback) returned non-Ok status"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_get_mempolicy_mode_writeback_pos
);

// ── GetMempolicy (239) — F_NODE|F_ADDR resolved-node writeback ───────
// MPOL_F_NODE|MPOL_F_ADDR requires an address belonging to the current
// address space. The ABI harness has no user AS, so Linux-compatible
// behavior is EFAULT rather than predicting a placement node.

fn smoke_abi_mem2_get_mempolicy_node_query_pos() -> TestResult {
    with_setup(|| {
        let mut node_out = [0xFFu8; 4];
        // flags = MPOL_F_NODE(1) | MPOL_F_ADDR(2) = 3; addr=0 (unbound).
        let args = SyscallArgs {
            arg0: node_out.as_mut_ptr() as u64,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            arg4: 3,
            arg5: 0,
        };
        match call(Syscall::GetMempolicy.raw(), args) {
            Some(-14) => Ok(()),
            Some(_) => Err("get_mempolicy(F_NODE|F_ADDR) should return EFAULT without an AS"),
            None => Err("get_mempolicy(F_NODE|F_ADDR) returned non-Ok status"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_get_mempolicy_node_query_pos);

// ── MovePages (279) — EFAULT on a non-canonical status pointer ───────
// abi_mem_tests covers the good status writeback and the oversized
// count. The `copy_to_user(...).is_err()` arm (EFAULT) is a distinct
// third path. We trigger it with a NON-CANONICAL status pointer (bit 48
// set, bits 49..63 clear): validate_user_range rejects it with EFAULT
// BEFORE any dereference, so the test never wild-writes. (A tiny address
// like 0x1 is canonical and would actually be dereferenced — must avoid.)

fn smoke_abi_mem2_move_pages_bad_status_neg() -> TestResult {
    with_setup(|| {
        // count=1, status = 0x0001_0000_0000_0000 (non-canonical) → EFAULT
        // from validate_user_range, no dereference.
        let args = SyscallArgs {
            arg0: 0,
            arg1: 1,
            arg2: 0,
            arg3: 0,
            arg4: 0x0001_0000_0000_0000,
            arg5: 0,
        };
        // `move_pages` writes per-page status, so an unwritable status
        // pointer is -EFAULT before any page is examined.
        match call(Syscall::MovePages.raw(), args) {
            Some(v) if v == EFAULT => Ok(()),
            Some(0) => Err("move_pages with a bad status ptr should not succeed"),
            Some(_) => Err("move_pages(bad status) should be -EFAULT"),
            None => Err("move_pages(EFAULT) should be Ok(-EFAULT)"),
        }
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_move_pages_bad_status_neg);

// ── MovePages (279) — count boundary (exactly 1<<20) ─────────────────
// abi_mem_tests pins (1<<20)+1 → EINVAL. The boundary value 1<<20 is
// NOT over the cap (`count > 1<<20` is strict), so validation advances to
// the required page/status pointers and returns EFAULT, not EINVAL.

fn smoke_abi_mem2_move_pages_count_boundary_efault_neg() -> TestResult {
    with_setup(|| {
        // count == 1<<20 (the cap, inclusive), pointers null → EFAULT.
        let args = a1(0, 1u64 << 20);
        match call(Syscall::MovePages.raw(), args) {
            Some(v) if v == EFAULT => Ok(()),
            Some(v) if v == EINVAL => Err("move_pages(count==1<<20) is the cap, not over it"),
            Some(_) => Err("move_pages(count==1<<20, null pointers) should be -EFAULT"),
            None => Err("move_pages(boundary) returned non-Ok status"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_move_pages_count_boundary_efault_neg
);

// ── ProcessMadvise (440) — iovcnt boundary (exactly 1024) ────────────
// abi_mem_tests pins iovcnt=2048 → EINVAL and a bogus pidfd → EBADF.
// The boundary 1024 is NOT over the cap (`iovcnt > 1024` is strict), so
// it PASSES the iovcnt check and falls through to the pidfd lookup,
// which fails for a bogus fd → EBADF. Pins the off-by-one boundary AND
// that the EBADF arm is reached after a max-but-valid iovcnt.

fn smoke_abi_mem2_process_madvise_iovcnt_boundary_neg() -> TestResult {
    with_setup(|| {
        // pidfd=999 (not open), iovcnt=1024 (== cap, allowed), advice=4. The
        // iovec array is imported before the pidfd (mm/madvise.c:2123), so it
        // must be readable for the -EBADF to be reached.
        let iov = alloc::vec![0u64; 2 * 1024];
        let args = a3(999, iov.as_ptr() as u64, 1024, 4);
        match call(Syscall::ProcessMadvise.raw(), args) {
            Some(v) if v == EBADF => Ok(()),
            Some(v) if v == EINVAL => {
                Err("iovcnt==1024 is the cap, not over it (should reach EBADF)")
            }
            Some(_) => Err("process_madvise(iovcnt==1024, bad pidfd) should be -EBADF"),
            None => Err("process_madvise(boundary) should be Ok(-EBADF)"),
        }
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_process_madvise_iovcnt_boundary_neg
);

// ── Mincore (27) — EFAULT path is unreachable (no-AS) note ───────────
// abi_mem_tests already pins mincore's unaligned-EINVAL and no-AS
// InvalidOp arms. Its residency-writeback and EFAULT arms both sit
// AFTER the AS lookup, so they are unreachable from this harness (no
// per-task AddressSpace). Documented here; no test — a no-op pin would
// violate the "never always-pass" rule.

// ── Msync (26) — mapped success path is unreachable (no-AS) note ─────
// abi_mem_tests pins msync's unaligned-EINVAL and no-mapping-ENOMEM
// arms. The `mapped == true → ok(0)` arm needs a live mapping in a
// per-task AddressSpace the harness cannot build, so it is unreachable;
// documented, no test.
//
// The MS_INVALIDATE-over-VM_LOCKED → -EBUSY arm (`mm/msync.c`) is
// unreachable here for the same reason: with no AddressSpace,
// `current_address_space()` is None and the check short-circuits to
// false, leaving the existing no-mapping ENOMEM — which is what
// smoke_abi_mem_msync_no_mapping_pos already pins, so that arm stays
// covered. The state the EBUSY decision actually reads is pinned in the
// memory crate by smoke_memory_perms_intersecting_reports_locked, which
// covers the case this harness cannot: a range spanning an unlocked and
// a locked VMA still reporting LOCKED.

// ── mseal(2) ──────────────────────────────────────────────────────────
//
// Sealing makes a range permanently immune to the operations that could
// replace what is mapped there. It is MONOTONIC — `unseal()` does not exist,
// deliberately — which is why a case only ever has to prove that something
// became refused, never that it became allowed again.

static MSEAL_AS: narf_lib::sync::IrqSafeSpinLock<
    Option<alloc::sync::Arc<narf_memory::AddressSpace>>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

fn lookup_mseal_as() -> Option<alloc::sync::Arc<narf_memory::AddressSpace>> {
    MSEAL_AS.lock().clone()
}

/// A real address space with one anonymous RW mapping, and the address of
/// that mapping. `mseal` needs a range that is actually mapped — an
/// unmapped one is -ENOMEM before anything is recorded.
fn with_mseal_as(
    body: impl FnOnce(u64, u64) -> Result<(), &'static str>,
) -> Result<(), &'static str> {
    const LEN: u64 = 0x4000; // four pages, so a sub-range is distinguishable
                             // SAFETY: kernel tests run after paging is enabled; the new root stays
                             // owned by MSEAL_AS for the whole sequence.
    let as_ref = match unsafe { narf_memory::AddressSpace::new_for_user() } {
        Ok(a) => alloc::sync::Arc::new(a),
        Err(_) => return Err("failed to create an mseal test address space"),
    };
    drop(MSEAL_AS.replace(Some(alloc::sync::Arc::clone(&as_ref))));
    crate::handlers::install_address_space_lookup(lookup_mseal_as);
    let base = as_ref.reserve_mmap_va(LEN);
    let result = if base == 0 {
        Err("failed to reserve a test mapping")
    } else {
        // MAP_ANONYMOUS | MAP_PRIVATE, RW, at a fixed address.
        let args = SyscallArgs {
            arg0: base,
            arg1: LEN,
            arg2: 3,    // PROT_READ | PROT_WRITE
            arg3: 0x32, // MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED
            arg4: (-1i64) as u64,
            arg5: 0,
        };
        match call(Syscall::Mmap.raw(), args) {
            Some(v) if v as u64 == base => body(base, LEN),
            _ => Err("failed to map the test range"),
        }
    };
    crate::handlers::restore_address_space_lookup(None);
    drop(MSEAL_AS.replace(None));
    result
}

/// A sealed range refuses every operation that could replace it.
///
/// The five are the ones `mm/mseal.c` lists: munmap, mremap, mprotect,
/// pkey_mprotect and `mmap(MAP_FIXED)`. Each is checked AFTER sealing and
/// each must be -EPERM — a seal that stops only some of them stops none of
/// them, because any one is enough to put different contents at the address.
fn smoke_abi_mem2_mseal_refuses_replacing_operations() -> TestResult {
    with_setup(|| {
        with_mseal_as(|base, len| {
            // Before sealing, mprotect over the range works — so the refusals
            // below are the seal and not some unrelated failure.
            if call(Syscall::MProtect.raw(), a2(base, len, 1)) != Some(0) {
                return Err("mprotect should work before the range is sealed");
            }
            if call(Syscall::Mseal.raw(), a2(base, len, 0)) != Some(0) {
                return Err("mseal over a mapped range should succeed");
            }
            // "adding a seal on an already sealed memory is a no-action (no
            // error)".
            if call(Syscall::Mseal.raw(), a2(base, len, 0)) != Some(0) {
                return Err("re-sealing an already sealed range must not be an error");
            }
            if call(Syscall::MProtect.raw(), a2(base, len, 1)) != Some(EPERM) {
                return Err("mprotect over a sealed range must be -EPERM");
            }
            if call(Syscall::PkeyMprotect.raw(), a3(base, len, 1, 0)) != Some(EPERM) {
                return Err("pkey_mprotect over a sealed range must be -EPERM");
            }
            if call(Syscall::Mremap.raw(), a3(base, len, len * 2, 0)) != Some(EPERM) {
                return Err("mremap of a sealed range must be -EPERM");
            }
            // A destructive MAP_FIXED over the range.
            let fixed = SyscallArgs {
                arg0: base,
                arg1: len,
                arg2: 3,
                arg3: 0x32, // MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED
                arg4: (-1i64) as u64,
                arg5: 0,
            };
            if call(Syscall::Mmap.raw(), fixed) != Some(EPERM) {
                return Err("mmap(MAP_FIXED) over a sealed range must be -EPERM");
            }
            // munmap last — if it succeeded, everything above would be moot.
            if call(Syscall::Munmap.raw(), a1(base, len)) != Some(EPERM) {
                return Err("munmap of a sealed range must be -EPERM");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_mseal_refuses_replacing_operations
);

/// A sub-range seal protects only what it covers, and any OVERLAP is enough
/// to refuse.
///
/// Overlap and not containment: unmapping a range that is half sealed would
/// still leave a hole where the sealed half was, which is exactly what
/// sealing exists to prevent.
fn smoke_abi_mem2_mseal_partial_range() -> TestResult {
    const PAGE: u64 = 0x1000;
    with_setup(|| {
        with_mseal_as(|base, len| {
            // Seal only the second page of four.
            if call(Syscall::Mseal.raw(), a2(base + PAGE, PAGE, 0)) != Some(0) {
                return Err("sealing a sub-range should succeed");
            }
            // The first page is untouched.
            if call(Syscall::MProtect.raw(), a2(base, PAGE, 1)) != Some(0) {
                return Err("a page outside the seal must still be mprotect-able");
            }
            // The fourth page too.
            if call(Syscall::MProtect.raw(), a2(base + 3 * PAGE, PAGE, 1)) != Some(0) {
                return Err("a later page outside the seal must still be mprotect-able");
            }
            // A range that merely OVERLAPS the sealed page is refused.
            if call(Syscall::MProtect.raw(), a2(base, 2 * PAGE, 1)) != Some(EPERM) {
                return Err("a range overlapping the seal must be -EPERM");
            }
            // And the whole mapping, which contains it.
            if call(Syscall::Munmap.raw(), a1(base, len)) != Some(EPERM) {
                return Err("unmapping a range containing the seal must be -EPERM");
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_mseal_partial_range);

/// `mseal`'s own argument rules.
///
/// ```text
/// if (flags)                 return -EINVAL;   /* reserved */
/// if (!PAGE_ALIGNED(start))  return -EINVAL;
/// len = PAGE_ALIGN(len_in);
/// if (len_in && !len)        return -EINVAL;   /* rounded up to zero */
/// ```
///
/// and -ENOMEM for an address that is not mapped, or a gap inside the range
/// — sealing half a range would leave the caller believing all of it is
/// protected.
fn smoke_abi_mem2_mseal_argument_rules() -> TestResult {
    const PAGE: u64 = 0x1000;
    with_setup(|| {
        with_mseal_as(|base, len| {
            // `flags` is reserved.
            if call(Syscall::Mseal.raw(), a2(base, len, 1)) != Some(EINVAL) {
                return Err("a nonzero mseal flag must be -EINVAL");
            }
            // Unaligned start.
            if call(Syscall::Mseal.raw(), a2(base + 1, len, 0)) != Some(EINVAL) {
                return Err("an unaligned start must be -EINVAL");
            }
            // A length that rounds up to zero.
            if call(Syscall::Mseal.raw(), a2(base, u64::MAX, 0)) != Some(EINVAL) {
                return Err("a length that rounds up to zero must be -EINVAL");
            }
            // Zero length is a no-op, not an error — and must not seal
            // anything, or the mprotect below would fail.
            if call(Syscall::Mseal.raw(), a2(base, 0, 0)) != Some(0) {
                return Err("a zero length must be accepted as a no-op");
            }
            if call(Syscall::MProtect.raw(), a2(base, PAGE, 1)) != Some(0) {
                return Err("a zero-length mseal sealed something");
            }
            // An unmapped address.
            let unmapped = base + 0x1000_0000;
            if call(Syscall::Mseal.raw(), a2(unmapped, PAGE, 0)) != Some(ENOMEM) {
                return Err("sealing an unmapped address must be -ENOMEM");
            }
            // A range that starts inside the mapping and runs past its end
            // is a gap, and must seal nothing.
            if call(Syscall::Mseal.raw(), a2(base, len + PAGE, 0)) != Some(ENOMEM) {
                return Err("a range spanning a gap must be -ENOMEM");
            }
            if call(Syscall::MProtect.raw(), a2(base, PAGE, 1)) != Some(0) {
                return Err("a failed mseal sealed part of the range anyway");
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_mseal_argument_rules);

// ── mremap exact error precedence ────────────────────────────────────
fn smoke_abi_mem2_mremap_exact_errnos() -> TestResult {
    const PAGE: u64 = 0x1000;
    const MREMAP_MAYMOVE: u64 = 1;
    const MREMAP_FIXED: u64 = 2;
    with_setup(|| {
        // Parameter checks run first, even without an address space:
        // 1. Unaligned old_addr -> EINVAL
        if call(
            Syscall::Mremap.raw(),
            SyscallArgs {
                arg0: 0x1001,
                arg1: PAGE,
                arg2: PAGE,
                arg3: 0,
                arg4: 0,
                arg5: 0,
            },
        ) != Some(EINVAL)
        {
            return Err("mremap with unaligned old_addr must be -EINVAL");
        }
        // 2. Unknown flags -> EINVAL
        if call(
            Syscall::Mremap.raw(),
            SyscallArgs {
                arg0: 0x2000,
                arg1: PAGE,
                arg2: PAGE,
                arg3: 0x80,
                arg4: 0,
                arg5: 0,
            },
        ) != Some(EINVAL)
        {
            return Err("mremap with unknown flags must be -EINVAL");
        }
        // 3. new_len == 0 -> EINVAL
        if call(
            Syscall::Mremap.raw(),
            SyscallArgs {
                arg0: 0x2000,
                arg1: PAGE,
                arg2: 0,
                arg3: 0,
                arg4: 0,
                arg5: 0,
            },
        ) != Some(EINVAL)
        {
            return Err("mremap with new_len == 0 must be -EINVAL");
        }
        // 4. MREMAP_FIXED without MREMAP_MAYMOVE -> EINVAL
        if call(
            Syscall::Mremap.raw(),
            SyscallArgs {
                arg0: 0x2000,
                arg1: PAGE,
                arg2: PAGE,
                arg3: MREMAP_FIXED,
                arg4: 0x4000,
                arg5: 0,
            },
        ) != Some(EINVAL)
        {
            return Err("mremap with MREMAP_FIXED without MREMAP_MAYMOVE must be -EINVAL");
        }
        // 5. MREMAP_FIXED with unaligned new_addr -> EINVAL
        if call(
            Syscall::Mremap.raw(),
            SyscallArgs {
                arg0: 0x2000,
                arg1: PAGE,
                arg2: PAGE,
                arg3: MREMAP_FIXED | MREMAP_MAYMOVE,
                arg4: 0x4001,
                arg5: 0,
            },
        ) != Some(EINVAL)
        {
            return Err("mremap with unaligned new_addr must be -EINVAL");
        }
        // 6. Overlapping source and destination under FIXED -> EINVAL
        if call(
            Syscall::Mremap.raw(),
            SyscallArgs {
                arg0: 0x2000,
                arg1: PAGE,
                arg2: PAGE,
                arg3: MREMAP_FIXED | MREMAP_MAYMOVE,
                arg4: 0x2000,
                arg5: 0,
            },
        ) != Some(EINVAL)
        {
            return Err("mremap with overlapping target must be -EINVAL");
        }

        // Test with a real address space and sealed range:
        with_mseal_as(|base, len| {
            if call(Syscall::Mseal.raw(), a2(base, len, 0)) != Some(0) {
                return Err("sealing the test range failed");
            }
            // Invalid parameters over a sealed range must return -EINVAL, NOT -EPERM!
            if call(
                Syscall::Mremap.raw(),
                SyscallArgs {
                    arg0: base + 1,
                    arg1: PAGE,
                    arg2: PAGE,
                    arg3: 0,
                    arg4: 0,
                    arg5: 0,
                },
            ) != Some(EINVAL)
            {
                return Err("unaligned mremap on sealed range must be -EINVAL, not -EPERM");
            }
            if call(
                Syscall::Mremap.raw(),
                SyscallArgs {
                    arg0: base,
                    arg1: PAGE,
                    arg2: 0,
                    arg3: 0,
                    arg4: 0,
                    arg5: 0,
                },
            ) != Some(EINVAL)
            {
                return Err("zero new_len mremap on sealed range must be -EINVAL, not -EPERM");
            }
            // Valid mremap parameters over a sealed range must return -EPERM
            if call(
                Syscall::Mremap.raw(),
                SyscallArgs {
                    arg0: base,
                    arg1: PAGE,
                    arg2: PAGE,
                    arg3: MREMAP_MAYMOVE,
                    arg4: 0,
                    arg5: 0,
                },
            ) != Some(EPERM)
            {
                return Err("valid mremap on sealed range must be -EPERM");
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_mremap_exact_errnos);

// ── msync exact error precedence ─────────────────────────────────────
fn smoke_abi_mem2_msync_exact_errnos() -> TestResult {
    const PAGE: u64 = 0x1000;
    const MS_ASYNC: u64 = 1;
    const MS_SYNC: u64 = 4;
    with_setup(|| {
        // Unaligned addr -> EINVAL
        if call(Syscall::Msync.raw(), a2(0x1001, PAGE, MS_SYNC)) != Some(EINVAL) {
            return Err("msync with unaligned addr must be -EINVAL");
        }
        // Both MS_ASYNC and MS_SYNC -> EINVAL
        if call(Syscall::Msync.raw(), a2(0x2000, PAGE, MS_ASYNC | MS_SYNC)) != Some(EINVAL) {
            return Err("msync with both MS_ASYNC and MS_SYNC must be -EINVAL");
        }
        // Unknown flags -> EINVAL
        if call(Syscall::Msync.raw(), a2(0x2000, PAGE, 0x80)) != Some(EINVAL) {
            return Err("msync with unknown flags must be -EINVAL");
        }
        // Zero length -> 0 (success)
        if call(Syscall::Msync.raw(), a2(0x2000, 0, MS_SYNC)) != Some(0) {
            return Err("msync with len == 0 must return 0");
        }
        // Length in the last page wraps to 0 in PAGE_ALIGN, folding to end == start success (0)
        if call(Syscall::Msync.raw(), a2(0x2000, u64::MAX - 0x100, MS_SYNC)) != Some(0) {
            return Err("msync with last-page length must fold to end == start success (0)");
        }
        // Wrapped range where end < start -> ENOMEM
        if call(
            Syscall::Msync.raw(),
            a2(0x2000, 0xFFFF_FFFF_FFFF_0000, MS_SYNC),
        ) != Some(ENOMEM)
        {
            return Err("msync with wrapped range (end < start) must be -ENOMEM");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_msync_exact_errnos);

// ── mprotect exact error precedence ──────────────────────────────────
fn smoke_abi_mem2_mprotect_exact_errnos() -> TestResult {
    const PAGE: u64 = 0x1000;
    const PROT_READ: u64 = 1;
    const PROT_GROWSDOWN: u64 = 0x0100_0000;
    const PROT_GROWSUP: u64 = 0x0200_0000;
    with_setup(|| {
        // Contradictory growsdown + growsup -> EINVAL
        if call(
            Syscall::MProtect.raw(),
            a2(0x2000, PAGE, PROT_GROWSDOWN | PROT_GROWSUP),
        ) != Some(EINVAL)
        {
            return Err("mprotect with growsdown and growsup must be -EINVAL");
        }
        // Unaligned addr -> EINVAL
        if call(Syscall::MProtect.raw(), a2(0x1001, PAGE, PROT_READ)) != Some(EINVAL) {
            return Err("mprotect with unaligned addr must be -EINVAL");
        }
        // Zero length -> 0 (success)
        if call(Syscall::MProtect.raw(), a2(0x2000, 0, PROT_READ)) != Some(0) {
            return Err("mprotect with len == 0 must return 0");
        }
        // Unknown prot bits -> EINVAL
        if call(Syscall::MProtect.raw(), a2(0x2000, PAGE, 0x100)) != Some(EINVAL) {
            return Err("mprotect with unknown prot bits must be -EINVAL");
        }
        // Wrapped range (end <= start) -> ENOMEM
        if call(
            Syscall::MProtect.raw(),
            a2(0x2000, u64::MAX - 0x100, PROT_READ),
        ) != Some(ENOMEM)
        {
            return Err("mprotect with wrapped range must be -ENOMEM");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_mprotect_exact_errnos);

/// `do_mprotect_pkey` goes from mapping to mapping: those before the first error have
/// changed. A sealed one is `EPERM` in its turn, and `READ_IMPLIES_EXEC` gives
/// `PROT_EXEC` to each mapping that may have it.
fn smoke_abi_mem2_mprotect_goes_mapping_by_mapping() -> TestResult {
    use narf_memory::{Region, RegionPerms, VirtAddr};

    const PAGE: u64 = 0x1000;
    const PROT_READ: u64 = 1;
    const READ_IMPLIES_EXEC: u64 = 0x0040_0000;
    with_setup(|| {
        with_mseal_as(|base, len| {
            let space = MSEAL_AS.lock().clone().ok_or("no address space")?;
            let has = |page: u64, access: RegionPerms| {
                space
                    .mapping_at(VirtAddr::new(base + page * PAGE))
                    .is_some_and(|mapping| mapping.perms.contains(access))
            };
            if call(Syscall::Mseal.raw(), a2(base + 2 * PAGE, PAGE, 0)) != Some(0) {
                return Err("sealing a page should succeed");
            }
            if call(Syscall::MProtect.raw(), a2(base, len, PROT_READ)) != Some(EPERM) {
                return Err("mprotect over a sealed page must be -EPERM");
            }
            if [0, 1, 2, 3].map(|page| has(page, RegionPerms::WRITE)) != [false, false, true, true]
            {
                return Err("mprotect did not change just what lies before the sealed page");
            }
            // Next to the first two pages, one that may never be executed.
            let guarded = base - PAGE;
            let never = Region {
                base: VirtAddr::new(guarded),
                len: PAGE,
                perms: RegionPerms::READ | RegionPerms::WRITE | RegionPerms::NO_MAY_EXEC,
                phys: alloc::vec![narf_memory::PhysAddr::new(0)].into(),
            };
            if space.map_region(never).is_err() {
                return Err("the page before the mapping was taken");
            }
            crate::handlers::__test_personality_reset();
            let _ = call(Syscall::Personality.raw(), a0(READ_IMPLIES_EXEC));
            let changed = call(Syscall::MProtect.raw(), a2(guarded, 3 * PAGE, PROT_READ));
            crate::handlers::__test_personality_reset();
            if changed != Some(0) {
                return Err("mprotect(PROT_READ) under READ_IMPLIES_EXEC failed");
            }
            let guarded_exec = space
                .mapping_at(VirtAddr::new(guarded))
                .is_none_or(|mapping| mapping.perms.contains(RegionPerms::EXEC));
            if guarded_exec || !has(0, RegionPerms::EXEC) || !has(1, RegionPerms::EXEC) {
                return Err("PROT_EXEC is not implied for just the mappings that may have it");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_mprotect_goes_mapping_by_mapping
);

/// `MREMAP_FIXED` with one length moves every mapping in the range and keeps the gaps
/// between them; the range may not begin with a gap, and a sealed page ends the move
/// with what lies before it moved (`remap_move`, `mm/mremap.c`). One at the destination
/// stays (`do_munmap`).
fn smoke_abi_mem2_mremap_moves_mapping_by_mapping() -> TestResult {
    use narf_memory::VirtAddr;

    const PAGE: u64 = 0x1000;
    with_setup(|| {
        with_mseal_as(|base, len| {
            let space = MSEAL_AS.lock().clone().ok_or("no address space")?;
            let mapped = |at: u64| {
                [0, 1, 2, 3].map(|page| space.mapping_at(VirtAddr::new(at + page * PAGE)).is_some())
            };
            let remap = |from: u64, len: u64, to: u64| {
                let args = SyscallArgs {
                    arg0: from,
                    arg1: len,
                    arg2: len,
                    arg3: 3, // MREMAP_MAYMOVE | MREMAP_FIXED
                    arg4: to,
                    arg5: 0,
                };
                call(Syscall::Mremap.raw(), args)
            };
            // Three mappings: one page, a gap, a read-only page, and the last one.
            if call(Syscall::Munmap.raw(), a1(base + PAGE, PAGE)) != Some(0)
                || call(Syscall::MProtect.raw(), a2(base + 2 * PAGE, PAGE, 1)) != Some(0)
            {
                return Err("could not cut the test range");
            }
            let there = base + 0x100 * PAGE;
            if remap(base + PAGE, 3 * PAGE, there) != Some(EFAULT)
                || mapped(base) != [true, false, true, true]
            {
                return Err("a move that begins with a gap is not -EFAULT");
            }
            if remap(base, len, there) != Some(there as i64) {
                return Err("a move over several mappings failed");
            }
            if mapped(there) != [true, false, true, true] || mapped(base) != [false; 4] {
                return Err("the mappings did not move with the gap between them");
            }
            if call(Syscall::Mseal.raw(), a2(there + 3 * PAGE, PAGE, 0)) != Some(0) {
                return Err("sealing a page should succeed");
            }
            if remap(there, len, base) != Some(EPERM) {
                return Err("a move over a sealed page must be -EPERM");
            }
            if mapped(base) != [true, false, true, false]
                || mapped(there) != [false, false, false, true]
            {
                return Err("the move did not stop at the sealed page");
            }
            if remap(base, PAGE, there + 3 * PAGE) != Some(EPERM) {
                return Err("a move onto a sealed page must be -EPERM");
            }
            if !mapped(base)[0] || !mapped(there)[3] {
                return Err("a refused move onto a sealed page changed the mappings");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_mremap_moves_mapping_by_mapping
);

/// `PROT_GROWSDOWN` changes a stack from its lowest page on; it is `EINVAL` for another
/// mapping and `ENOMEM` for none. Nothing grows up.
fn smoke_abi_mem2_mprotect_growsdown_takes_the_stack() -> TestResult {
    use narf_memory::{RegionPerms, VirtAddr};

    const PAGE: u64 = 0x1000;
    const PROT_READ: u64 = 1;
    const PROT_GROWSDOWN: u64 = 0x0100_0000;
    const PROT_GROWSUP: u64 = 0x0200_0000;
    with_setup(|| {
        with_mseal_as(|base, _| {
            let space = MSEAL_AS.lock().clone().ok_or("no address space")?;
            let stack = SyscallArgs {
                arg0: 0,
                arg1: 4 * PAGE,
                arg2: 3,      // PROT_READ | PROT_WRITE
                arg3: 0x0122, // MAP_PRIVATE | MAP_ANONYMOUS | MAP_GROWSDOWN
                arg4: (-1i64) as u64,
                arg5: 0,
            };
            let stack = match call(Syscall::Mmap.raw(), stack) {
                Some(at) if at > 0 => at as u64,
                _ => return Err("mmap(MAP_GROWSDOWN) failed"),
            };
            let protect = |at: u64, prot: u64| call(Syscall::MProtect.raw(), a2(at, PAGE, prot));
            let unmapped = base - 16 * PAGE;
            if protect(base, PROT_READ | PROT_GROWSDOWN) != Some(EINVAL)
                || protect(stack, PROT_READ | PROT_GROWSUP) != Some(EINVAL)
                || protect(unmapped, PROT_READ | PROT_GROWSDOWN) != Some(ENOMEM)
                || protect(unmapped, PROT_READ | PROT_GROWSUP) != Some(ENOMEM)
                || protect(unmapped, 7) != Some(ENOMEM)
            {
                return Err("a mapping that does not grow was extended");
            }
            if protect(stack + 2 * PAGE, PROT_READ | PROT_GROWSDOWN) != Some(0) {
                return Err("mprotect(PROT_GROWSDOWN) of a stack failed");
            }
            let writable = [0, 1, 2, 3].map(|page| {
                space
                    .mapping_at(VirtAddr::new(stack + page * PAGE))
                    .is_some_and(|mapping| mapping.perms.contains(RegionPerms::WRITE))
            });
            if writable != [false, false, false, true] {
                return Err("the change did not begin at the lowest page of the stack");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_mprotect_growsdown_takes_the_stack
);

// ── madvise exact error precedence ───────────────────────────────────
fn smoke_abi_mem2_madvise_exact_errnos() -> TestResult {
    const PAGE: u64 = 0x1000;
    const MADV_DONTNEED: u64 = 4;
    with_setup(|| {
        // Unknown advice -> EINVAL
        if call(Syscall::Madvise.raw(), a2(0x2000, PAGE, 9999)) != Some(EINVAL) {
            return Err("madvise with unknown advice must be -EINVAL");
        }
        // Unaligned addr -> EINVAL
        if call(Syscall::Madvise.raw(), a2(0x1001, PAGE, MADV_DONTNEED)) != Some(EINVAL) {
            return Err("madvise with unaligned addr must be -EINVAL");
        }
        // Zero length -> 0 (success)
        if call(Syscall::Madvise.raw(), a2(0x2000, 0, MADV_DONTNEED)) != Some(0) {
            return Err("madvise with len == 0 must return 0");
        }
        // Wrapped range (start + len < start) -> EINVAL
        if call(
            Syscall::Madvise.raw(),
            a2(0x2000, u64::MAX - 0x100, MADV_DONTNEED),
        ) != Some(EINVAL)
        {
            return Err("madvise with wrapped range must be -EINVAL");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_madvise_exact_errnos);

// ── madvise and process_madvise, mapping by mapping ──────────────────

/// [`with_mseal_as`] whose four pages are all there. `body` gets the address space and the
/// address of the first page.
fn with_four_pages(
    body: impl FnOnce(&narf_memory::AddressSpace, u64) -> Result<(), &'static str>,
) -> TestResult {
    with_setup(|| {
        with_mseal_as(|base, _len| {
            let space = MSEAL_AS
                .lock()
                .clone()
                .ok_or("test address space vanished")?;
            touch_pages(&space, base, &[0, 1, 2, 3])?;
            body(&space, base)
        })
    })
}

fn touch_pages(
    space: &narf_memory::AddressSpace,
    base: u64,
    pages: &[u64],
) -> Result<(), &'static str> {
    for page in pages {
        // SAFETY: the page lies in a mapping of the test's live root.
        unsafe { space.demand_alloc_page(narf_memory::VirtAddr::new(base + page * 0x1000)) }
            .map_err(|_| "could not fault a page in")?;
    }
    Ok(())
}

/// Which of the four pages from `base` on the mappings have.
fn pages_there(space: &narf_memory::AddressSpace, base: u64) -> [bool; 4] {
    [0, 1, 2, 3].map(|page| {
        space
            .page_backing(narf_memory::VirtAddr::new(base + page * 0x1000))
            .is_some_and(|(_, phys)| phys.raw() != 0)
    })
}

/// `madvise_walk_vmas`: `MADV_DONTNEED` and `MADV_FREE` do what lies before a locked
/// mapping and are EINVAL there, `MADV_DONTNEED_LOCKED` does that one too. A hole is passed
/// over and ENOMEM at the end. `can_madvise_modify`: a sealed mapping that may not be
/// written to is EPERM in the same way, and one that may be is no obstacle.
fn smoke_abi_mem2_madvise_goes_mapping_by_mapping() -> TestResult {
    const PAGE: u64 = 0x1000;
    const MADV_DONTNEED: u64 = 4;
    const MADV_FREE: u64 = 8;
    const MADV_DONTNEED_LOCKED: u64 = 24;
    with_four_pages(|space, base| {
        let advise = |page: u64, pages: u64, advice| {
            let range = a2(base + page * PAGE, pages * PAGE, advice);
            call(Syscall::Madvise.raw(), range)
        };
        if call(Syscall::MLock.raw(), a1(base + 2 * PAGE, PAGE)) != Some(0) {
            return Err("mlock failed");
        }
        if advise(0, 4, MADV_DONTNEED) != Some(EINVAL)
            || pages_there(space, base) != [false, false, true, true]
        {
            return Err("MADV_DONTNEED did not end at the locked mapping with EINVAL");
        }
        if advise(2, 2, MADV_FREE) != Some(EINVAL) {
            return Err("MADV_FREE of a locked mapping is not EINVAL");
        }
        if advise(0, 4, MADV_DONTNEED_LOCKED) != Some(0) || pages_there(space, base) != [false; 4] {
            return Err("MADV_DONTNEED_LOCKED did not take every page");
        }
        if call(Syscall::MUnlock.raw(), a1(base + 2 * PAGE, PAGE)) != Some(0)
            || call(Syscall::Munmap.raw(), a1(base + PAGE, PAGE)) != Some(0)
        {
            return Err("munlock or munmap failed");
        }
        touch_pages(space, base, &[0, 2, 3])?;
        if advise(0, 4, MADV_DONTNEED) != Some(ENOMEM) || pages_there(space, base) != [false; 4] {
            return Err("MADV_DONTNEED did not pass over the hole, or it is not ENOMEM");
        }
        if advise(0, 4, MADV_FREE) != Some(ENOMEM) {
            return Err("MADV_FREE over a hole is not ENOMEM");
        }

        touch_pages(space, base, &[0, 2, 3])?;
        if call(Syscall::MProtect.raw(), a2(base + 2 * PAGE, PAGE, 1)) != Some(0)
            || call(Syscall::Mseal.raw(), a2(base + 2 * PAGE, 2 * PAGE, 0)) != Some(0)
        {
            return Err("sealing the last two pages failed");
        }
        if advise(0, 4, MADV_DONTNEED) != Some(EPERM)
            || pages_there(space, base) != [false, false, true, true]
        {
            return Err("MADV_DONTNEED did not end at the sealed mapping with EPERM");
        }
        if advise(3, 1, MADV_DONTNEED) != Some(0)
            || pages_there(space, base) != [false, false, true, false]
        {
            return Err("a sealed mapping that may be written to kept its page");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_madvise_goes_mapping_by_mapping
);

/// `vector_madvise`: the ranges before the first one that fails count, whole ones only, and
/// an error is seen if that is the first.
fn smoke_abi_mem2_process_madvise_counts_whole_ranges() -> TestResult {
    const PAGE: u64 = 0x1000;
    const MADV_DONTNEED: u64 = 4;
    const PIDFD_SELF_THREAD: u64 = (-10000i64) as u64;
    with_four_pages(|space, base| {
        // Each range is a page and a number of bytes.
        let advise = |ranges: &[(u64, u64)], advice| {
            let iov: alloc::vec::Vec<[u64; 2]> = ranges
                .iter()
                .map(|(page, len)| [base + page * PAGE, *len])
                .collect();
            let args = a4(
                PIDFD_SELF_THREAD,
                iov.as_ptr() as u64,
                iov.len() as u64,
                advice,
                0,
            );
            call(Syscall::ProcessMadvise.raw(), args)
        };
        if call(Syscall::MLock.raw(), a1(base + 2 * PAGE, PAGE)) != Some(0) {
            return Err("mlock failed");
        }
        // The first range is all done, of the second only the page before the locked one.
        let ranges = [(0, PAGE - 1), (1, 2 * PAGE), (3, PAGE)];
        if advise(&ranges, MADV_DONTNEED) != Some(PAGE as i64 - 1) {
            return Err("process_madvise did not count the one range that it did");
        }
        if pages_there(space, base) != [false, false, true, true] {
            return Err("process_madvise did not do what lies before the locked page alone");
        }
        if advise(&ranges[1..], MADV_DONTNEED) != Some(EINVAL) {
            return Err("the error of the first range is not that of process_madvise");
        }
        if advise(&[(4, PAGE)], MADV_DONTNEED) != Some(ENOMEM)
            || advise(&[(3, PAGE), (4, PAGE)], MADV_DONTNEED) != Some(PAGE as i64)
        {
            return Err("a range without a mapping is not ENOMEM, or the one before it is lost");
        }
        // Ranges without bytes are no error, unless the advice is.
        if advise(&[(0, 0), (1, 0)], MADV_DONTNEED) != Some(0)
            || advise(&[], 9999) != Some(EINVAL)
            || advise(&[(0, PAGE)], 9999) != Some(EINVAL)
        {
            return Err("process_madvise took advice that there is not, or refused no ranges");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_process_madvise_counts_whole_ranges
);

/// `mmap_zero_prepare`: a private mapping of `/dev/zero` is anonymous memory. `MADV_FREE`
/// gives its pages up, and one that is sealed and may not be written to keeps them. It has a
/// file all the same, so `MADV_WIPEONFORK` is not for it.
fn smoke_abi_mem2_private_zero_device_is_anonymous() -> TestResult {
    const PAGE: u64 = 0x1000;
    const MADV_DONTNEED: u64 = 4;
    const MADV_FREE: u64 = 8;
    const MADV_WIPEONFORK: u64 = 18;
    with_four_pages(|space, base| {
        let fd = call_open(c"/dev/zero".as_ptr() as u64, 0)
            .filter(|fd| *fd >= 0)
            .ok_or("/dev/zero did not open")? as u64;
        // The first two pages, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED.
        let mapped = call(Syscall::Mmap.raw(), a5(base, 2 * PAGE, 3, 0x12, fd, 0));
        if call(Syscall::Close.raw(), a0(fd)) != Some(0) || mapped != Some(base as i64) {
            return Err("mapping /dev/zero failed");
        }
        if pages_there(space, base) != [false, false, true, true] {
            return Err("the new mapping has pages before it is touched");
        }
        touch_pages(space, base, &[0, 1])?;
        let advise = |page: u64, advice| {
            let range = a2(base + page * PAGE, PAGE, advice);
            call(Syscall::Madvise.raw(), range)
        };
        if advise(0, MADV_FREE) != Some(0) {
            return Err("MADV_FREE is not for a private mapping of /dev/zero");
        }
        // On aarch64 the page goes at once.
        #[cfg(target_arch = "x86_64")]
        {
            space.discard_lazyfree_pages(8);
        }
        if pages_there(space, base) != [false, true, true, true] {
            return Err("MADV_FREE did not give up the page, or gave up another");
        }
        if advise(1, MADV_WIPEONFORK) != Some(EINVAL) {
            return Err("MADV_WIPEONFORK took a mapping that has a file");
        }
        if call(Syscall::MProtect.raw(), a2(base + PAGE, PAGE, 1)) != Some(0)
            || call(Syscall::Mseal.raw(), a2(base + PAGE, PAGE, 0)) != Some(0)
        {
            return Err("sealing the second page failed");
        }
        if advise(1, MADV_DONTNEED) != Some(EPERM)
            || pages_there(space, base) != [false, true, true, true]
        {
            return Err("a sealed mapping that may not be written to lost its page");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_private_zero_device_is_anonymous
);

/// `mmap_zero_prepare`: a shared mapping of `/dev/zero` is shared anonymous memory
/// (`shmem_zero_setup_desc`). It begins empty, keeps what is stored there when
/// `MADV_DONTNEED` takes the page, and `MADV_FREE` is not for it.
fn smoke_abi_mem2_shared_zero_device_is_shared_memory() -> TestResult {
    const PAGE: u64 = 0x1000;
    const MADV_DONTNEED: u64 = 4;
    const MADV_FREE: u64 = 8;
    with_four_pages(|space, base| {
        let fd = call_open(c"/dev/zero".as_ptr() as u64, u64::from(crate::fd::O_RDWR))
            .filter(|fd| *fd >= 0)
            .ok_or("/dev/zero did not open")? as u64;
        // The first two pages, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_FIXED.
        let mapped = call(Syscall::Mmap.raw(), a5(base, 2 * PAGE, 3, 0x11, fd, 0));
        if call(Syscall::Close.raw(), a0(fd)) != Some(0) || mapped != Some(base as i64) {
            return Err("mapping /dev/zero failed");
        }
        touch_pages(space, base, &[0, 1])?;
        let byte = || {
            let (perms, phys) = space
                .page_backing(narf_memory::VirtAddr::new(base))
                .filter(|(_, phys)| phys.raw() != 0)
                .ok_or("the page is not there")?;
            if !perms.contains(narf_memory::RegionPerms::SHMEM) {
                return Err("the mapping is not one of shared memory");
            }
            Ok(phys.kernel_mut_ptr::<u8>())
        };
        // SAFETY: the mapping has the page, and nothing else reads or writes it now.
        if unsafe { byte()?.replace(0x5A) } != 0 {
            return Err("the first page is not empty");
        }
        let advise = |advice| call(Syscall::Madvise.raw(), a2(base, PAGE, advice));
        if advise(MADV_FREE) != Some(EINVAL) || advise(MADV_DONTNEED) != Some(0) {
            return Err("MADV_FREE is for shared memory, or MADV_DONTNEED is not");
        }
        if pages_there(space, base) != [false, true, true, true] {
            return Err("MADV_DONTNEED did not take the page, or took another");
        }
        touch_pages(space, base, &[0])?;
        // SAFETY: as above.
        if unsafe { byte()?.read() } != 0x5A {
            return Err("what was stored in the mapping is gone");
        }
        if call(Syscall::Munmap.raw(), a1(base, 2 * PAGE)) != Some(0) {
            return Err("munmap failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_shared_zero_device_is_shared_memory
);

// ── madvise MADV_GUARD_INSTALL / MADV_GUARD_REMOVE ───────────────────

/// `madvise_guard_install` / `madvise_guard_remove` through the syscall:
/// a guard page faults SEGV_MAPERR although a VMA covers it; a hole is
/// -ENOMEM with the mapped part still processed (`madvise_walk_vmas`);
/// `is_valid_guard_vma` refuses an mlocked VMA for install (-EINVAL) but not
/// for remove.
fn smoke_abi_mem2_madvise_guard_install_remove() -> TestResult {
    const PAGE: u64 = 0x1000;
    const MADV_GUARD_INSTALL: u64 = 102;
    const MADV_GUARD_REMOVE: u64 = 103;
    const SEGV_MAPERR: i32 = 1;
    const SEGV_ACCERR: i32 = 2;
    with_setup(|| {
        with_mseal_as(|base, len| {
            let space = MSEAL_AS
                .lock()
                .clone()
                .ok_or("test address space vanished")?;
            let guarded = |va: u64| space.is_guard_page(narf_memory::VirtAddr::new(va));
            if call(
                Syscall::Madvise.raw(),
                a2(base + PAGE, PAGE, MADV_GUARD_INSTALL),
            ) != Some(0)
            {
                return Err("MADV_GUARD_INSTALL over a private anonymous page must succeed");
            }
            if !guarded(base + PAGE) || guarded(base) || guarded(base + 2 * PAGE) {
                return Err("MADV_GUARD_INSTALL marked the wrong pages");
            }
            if crate::handlers::page_fault_si_code(base + PAGE + 8) != SEGV_MAPERR {
                return Err("a fault on a guard page must be SEGV_MAPERR");
            }
            if crate::handlers::page_fault_si_code(base) != SEGV_ACCERR {
                return Err("an unguarded mapped page must stay SEGV_ACCERR");
            }
            // [base+3p, base+len+p) runs off the end of the VMA.
            if call(
                Syscall::Madvise.raw(),
                a2(base + 3 * PAGE, 2 * PAGE, MADV_GUARD_INSTALL),
            ) != Some(ENOMEM)
            {
                return Err("MADV_GUARD_INSTALL across a hole must be -ENOMEM");
            }
            if !guarded(base + 3 * PAGE) {
                return Err("the mapped part before a hole must still be guarded");
            }
            if call(Syscall::MLock.raw(), a2(base, PAGE, 0)) != Some(0) {
                return Err("setup: mlock of the first page failed");
            }
            if call(Syscall::Madvise.raw(), a2(base, PAGE, MADV_GUARD_INSTALL)) != Some(EINVAL) {
                return Err("MADV_GUARD_INSTALL over an mlocked VMA must be -EINVAL");
            }
            if call(Syscall::Madvise.raw(), a2(base, len, MADV_GUARD_REMOVE)) != Some(0) {
                return Err("MADV_GUARD_REMOVE over an mlocked VMA must succeed");
            }
            if (0..len / PAGE).any(|page| guarded(base + page * PAGE)) {
                return Err("MADV_GUARD_REMOVE left a marker");
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_madvise_guard_install_remove);

/// `can_madvise_modify`: MADV_GUARD_INSTALL is a discard (`is_discard`), so
/// it is -EPERM on a sealed read-only anonymous mapping; MADV_GUARD_REMOVE is
/// not a discard and stays allowed.
fn smoke_abi_mem2_madvise_guard_install_sealed_eperm() -> TestResult {
    const MADV_GUARD_INSTALL: u64 = 102;
    const MADV_GUARD_REMOVE: u64 = 103;
    with_setup(|| {
        with_mseal_as(|base, len| {
            if call(Syscall::MProtect.raw(), a2(base, len, 1)) != Some(0)
                || call(Syscall::Mseal.raw(), a2(base, len, 0)) != Some(0)
            {
                return Err("setup: seal a read-only anonymous mapping");
            }
            if call(Syscall::Madvise.raw(), a2(base, len, MADV_GUARD_INSTALL)) != Some(EPERM) {
                return Err("MADV_GUARD_INSTALL on a sealed read-only anon VMA must be -EPERM");
            }
            if call(Syscall::Madvise.raw(), a2(base, len, MADV_GUARD_REMOVE)) != Some(0) {
                return Err("MADV_GUARD_REMOVE is not a discard and must pass the seal");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_madvise_guard_install_sealed_eperm
);

/// `dup_mmap` copies `VM_SEALED`: what is sealed in the parent is sealed in a
/// fork child, and nothing else is.
fn smoke_abi_mem2_mseal_is_inherited_by_a_fork_child() -> TestResult {
    const PAGE: u64 = 0x1000;
    with_setup(|| {
        with_mseal_as(|base, _len| {
            // One by one, in an order that leaves gaps to close.
            for page in [0, 2, 1] {
                if call(Syscall::Mseal.raw(), a2(base + page * PAGE, PAGE, 0)) != Some(0) {
                    return Err("mseal over a mapped page should succeed");
                }
            }
            let parent = MSEAL_AS
                .lock()
                .clone()
                .ok_or("test address space vanished")?;
            // SAFETY: paging is live and `parent` is a well-formed address space.
            let child =
                unsafe { parent.clone_for_fork() }.map_err(|_| "forking the address space")?;
            drop(MSEAL_AS.replace(Some(alloc::sync::Arc::new(child))));
            if call(Syscall::Munmap.raw(), a1(base + PAGE, PAGE)) != Some(EPERM) {
                return Err("the child's copy of a sealed page is not sealed");
            }
            if call(Syscall::Munmap.raw(), a1(base + 3 * PAGE, PAGE)) != Some(0) {
                return Err("a page that is not sealed was sealed by the fork");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_mseal_is_inherited_by_a_fork_child
);

/// `mremap` and `mprotect` in a fork child work on inherited pages that the
/// child has not touched as they do on any other: `MREMAP_DONTUNMAP` moves such a
/// page, and so does an ordinary moving `mremap` after an `mprotect`.
fn smoke_abi_mem2_fork_child_moves_untouched_pages() -> TestResult {
    const PAGE: u64 = 0x1000;
    const MREMAP_MAYMOVE: u64 = 1;
    const MREMAP_DONTUNMAP: u64 = 4;
    const PROT_READ: u64 = 1;
    with_setup(|| {
        with_mseal_as(|base, len| {
            let parent = MSEAL_AS
                .lock()
                .clone()
                .ok_or("test address space vanished")?;
            let frame = |space: &narf_memory::AddressSpace, va: u64| {
                space
                    .page_backing(narf_memory::VirtAddr::new(va))
                    .map(|(_, phys)| phys)
                    .filter(|phys| phys.raw() != 0)
            };
            for page in 0..len / PAGE {
                // SAFETY: the page lies in a mapping of the test's live root.
                unsafe { parent.demand_alloc_page(narf_memory::VirtAddr::new(base + page * PAGE)) }
                    .map_err(|_| "could not fault the parent's pages in")?;
            }
            // SAFETY: paging is live and `parent` is a well-formed address space.
            let child =
                unsafe { parent.clone_for_fork() }.map_err(|_| "forking the address space")?;
            let child = alloc::sync::Arc::new(child);
            drop(MSEAL_AS.replace(Some(alloc::sync::Arc::clone(&child))));
            let mremap = |old: u64, old_len: u64, new_len: u64, flags: u64| match call(
                Syscall::Mremap.raw(),
                a4(old, old_len, new_len, flags, 0),
            ) {
                Some(address) if address > 0 => Ok(address as u64),
                _ => Err("mremap of an inherited page failed"),
            };
            let kept = mremap(base, PAGE, PAGE, MREMAP_MAYMOVE | MREMAP_DONTUNMAP)?;
            if frame(&child, kept) != frame(&parent, base) || frame(&child, base).is_some() {
                return Err("MREMAP_DONTUNMAP did not move the page");
            }
            if call(Syscall::MProtect.raw(), a2(base + PAGE, PAGE, PROT_READ)) != Some(0) {
                return Err("mprotect of an inherited page failed");
            }
            // The next page is in the way of growth, so this moves.
            let moved = mremap(base + PAGE, PAGE, 2 * PAGE, MREMAP_MAYMOVE)?;
            if moved == base + PAGE || frame(&child, moved) != frame(&parent, base + PAGE) {
                return Err("mremap after mprotect did not move the page");
            }
            if (0..len / PAGE).any(|page| frame(&parent, base + page * PAGE).is_none()) {
                return Err("the child's mremap reached the parent");
            }
            Ok(())
        })
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mem2_fork_child_moves_untouched_pages
);

// ── madvise: the advice a mapping keeps ──────────────────────────────

/// `madvise_vma_behavior`: the flag ends with the mapping, a hole is -ENOMEM
/// with the mapped part changed, and a mapping the advice is not for is
/// -EINVAL.
fn smoke_abi_mem2_madvise_kept_advice() -> TestResult {
    const PAGE: u64 = 0x1000;
    const MADV_DONTFORK: u64 = 10;
    const MADV_DOFORK: u64 = 11;
    const MADV_DONTDUMP: u64 = 16;
    const MADV_WIPEONFORK: u64 = 18;
    let mapped = |base: u64, flags: u64| {
        let args = SyscallArgs {
            arg0: base,
            arg1: PAGE,
            arg2: 3, // PROT_READ | PROT_WRITE
            arg3: flags,
            arg4: (-1i64) as u64,
            arg5: 0,
        };
        call(Syscall::Mmap.raw(), args) == Some(base as i64)
    };
    with_setup(|| {
        with_mseal_as(|base, _len| {
            let space = MSEAL_AS
                .lock()
                .clone()
                .ok_or("test address space vanished")?;
            let advise = |page: u64, pages: u64, advice: u64| {
                call(
                    Syscall::Madvise.raw(),
                    a2(base + page * PAGE, pages * PAGE, advice),
                )
            };
            if advise(1, 1, MADV_DONTDUMP) != Some(0) {
                return Err("MADV_DONTDUMP over a mapped page must succeed");
            }
            if crate::mapped_file::dont_dump_ranges(&space) != [(base + PAGE, PAGE)] {
                return Err("a core dump does not leave the page out");
            }
            // MAP_ANONYMOUS | MAP_PRIVATE | MAP_FIXED
            if call(Syscall::Munmap.raw(), a1(base + PAGE, PAGE)) != Some(0)
                || !mapped(base + PAGE, 0x32)
            {
                return Err("could not replace the page");
            }
            if !crate::mapped_file::dont_dump_ranges(&space).is_empty() {
                return Err("a new mapping has the advice of the one before it");
            }
            if advise(3, 2, MADV_DONTFORK) != Some(ENOMEM) {
                return Err("MADV_DONTFORK across a hole must be -ENOMEM");
            }
            let withheld = || {
                crate::mapped_file::mappings_with(&space, narf_memory::RegionPerms::DONT_FORK)
                    .next()
            };
            if withheld() != Some((base + 3 * PAGE, base + 4 * PAGE)) {
                return Err("the mapped part before a hole must have the advice");
            }
            if advise(0, 4, MADV_DOFORK) != Some(0) || withheld().is_some() {
                return Err("MADV_DOFORK did not take the advice back");
            }
            // MAP_ANONYMOUS | MAP_SHARED | MAP_FIXED
            if !mapped(base + 2 * PAGE, 0x31) {
                return Err("could not map a shared page");
            }
            if advise(2, 1, MADV_WIPEONFORK) != Some(EINVAL) {
                return Err("MADV_WIPEONFORK on a shared mapping must be -EINVAL");
            }
            if advise(3, 1, MADV_WIPEONFORK) != Some(0) {
                return Err("MADV_WIPEONFORK on private anonymous memory must succeed");
            }
            Ok(())
        })
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mem2_madvise_kept_advice);
