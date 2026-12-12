// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

#[allow(unused_imports)]
use super::*;

/// Remove the page-aligned range requested by `munmap(2)` while preserving
/// any prefix and suffix of an overlapping VMA.
///
/// `mm/vma.c::do_vmi_munmap` is the whole argument contract:
///
/// ```text
///     if ((offset_in_page(start)) || start > TASK_SIZE || len > TASK_SIZE-start)
///             return -EINVAL;
///     end = start + PAGE_ALIGN(len);
///     if (end == start)
///             return -EINVAL;
///     vma = vma_find(vmi, end);
///     if (!vma)
///             return 0;                       /* nothing there: success */
///     return do_vmi_align_munmap(...);        /* -ENOMEM if a split fails */
/// ```
///
/// Two distinct codes, and they say different things. **EINVAL** is "your
/// arguments are malformed" — a caller (glibc's `free`, a JIT releasing a code
/// slab) can only fix that by changing the address or length it computed.
/// **ENOMEM** is "the unmap itself could not be carried out": splitting a VMA
/// in the middle needs a new VMA, so a partial unmap can fail on memory
/// pressure or at `max_map_count` even though the arguments are perfect. A
/// caller that sees EINVAL there concludes its bookkeeping is corrupt and
/// aborts; ENOMEM tells it to drop other mappings and retry.
///
/// `AddressSpace::punch_fixed` already provides the required split + PTE
/// teardown + frame-release transaction used by `MAP_FIXED`; sharing that
/// primitive keeps the two overlapping-unmap paths identical, and it already
/// reports Ok for a range that contains no VMA at all — Linux's "return 0".
///
/// Returns the page-aligned range on success, or the POSIX-positive errno.
fn validate_munmap_range(base: u64, requested_len: u64) -> Result<(VirtAddr, u64), i64> {
    if base & 0xFFF != 0 || requested_len == 0 {
        return Err(EINVAL);
    }
    let len = requested_len
        .checked_add(0xFFF)
        .map(|value| value & !0xFFF)
        .filter(|&value| value != 0)
        .ok_or(EINVAL)?;
    let end = base.checked_add(len).ok_or(EINVAL)?;
    if end > AddressSpace::USER_HALF_END {
        return Err(EINVAL);
    }
    Ok((VirtAddr::new(base), len))
}

/// Transaction-held teardown for the Linux syscall path. File mapping owners
/// are prepared before the destructive address-space update and retired before
/// the VMA transaction is released, matching Linux's VMA close ordering.
///
/// `vms_gather_munmap_vmas` splits the first and last VMA of the range before
/// anything is unmapped, and a driver's `vm_ops->may_split` can refuse:
/// `perf_mmap_may_split` always does, so a range that cuts a perf ring is
/// `EINVAL` and unmaps nothing.
fn munmap_current_locked(
    as_ref: &AddressSpace,
    base: VirtAddr,
    len: u64,
) -> Result<(), i64> {
    if crate::mapped_file::split_refused(as_ref.identity(), base.as_u64(), base.as_u64() + len) {
        return Err(EINVAL);
    }
    crate::mapped_file::publish_current_punch(as_ref.identity(), base.as_u64(), len, || {
        // SAFETY: every caller holds `as_ref.with_vma_transaction()`.
        unsafe { as_ref.punch_fixed_locked_for_syscall(base, len) }
    })
    .map_err(|_| ENOMEM)?;
    // The closed VMAs' policies go with them.
    drop_mbind_range(as_ref.identity(), base.as_u64(), len);
    Ok(())
}

/// Returns the rounded length on success, or the POSIX-positive errno.
#[cfg(target_arch = "x86_64")]
fn munmap_core(as_ref: &AddressSpace, base: u64, requested_len: u64) -> Result<u64, i64> {
    let (base, len) = validate_munmap_range(base, requested_len)?;
    // Everything past here is the teardown transaction, not the arguments:
    // an allocation failure while splitting, or a backing shape NARF cannot
    // split yet, is a resource failure and must not masquerade as EINVAL.
    as_ref.punch_fixed(base, len).map_err(|_| ENOMEM)?;
    Ok(len)
}

/// Preserve the v1 native-ring `OpCode::Munmap` contract. Unlike Linux
/// syscall 11, that operation was published as base-only and removes the
/// complete VMA beginning at the supplied address. Keep it out of
/// `sys_munmap` so a raw Linux call with `len == 0` still returns `EINVAL`.
#[cfg(feature = "native-ring")]
pub(crate) fn munmap_native_v1(as_ref: &AddressSpace, base: u64) -> Result<(), ()> {
    let base = VirtAddr::new(base);
    let len = match as_ref.unmap_region(base) {
        Ok(region) => region.len,
        Err(_) => as_ref.unmap_huge_region(base).map_err(|_| ())?,
    };
    // The closed VMA's policy goes with it, a hugetlb VMA's too.
    drop_mbind_range(as_ref.identity(), base.as_u64(), len);
    crate::mapped_file::unmap_current(base.as_u64());
    // The mapping's dirty pages stay in the file cache (see sys_munmap).
    crate::mapped_file::unmapped();
    Ok(())
}

/// After a successful unmap: tell the flusher about any dirty file pages
/// it left behind, and — `balance_dirty_pages` — wait for the flusher if
/// dirtiers have got too far ahead of it. Killable, bounded, and after the
/// unmap is complete: the wait holds nothing.
fn left_dirty_pages_behind() {
    crate::mapped_file::unmapped();
    crate::mapped_file::throttle_dirtier();
}

pub(crate) fn sys_munmap(ctx: &mut dyn TrapContext) {
    let args = *ctx.args();
    let as_ref = match current_address_space() {
        Some(a) => a,
        None => {
            ctx.set_return(no_address_space());
            return;
        }
    };
    let (base, len) = match validate_munmap_range(args.arg0, args.arg1) {
        Ok(range) => range,
        Err(errno) => {
            ctx.set_return(errno_ret(errno));
            return;
        }
    };
    // `mm/vma.c::vms_gather_munmap_vmas`: `if (vma_is_sealed(vms->vma))`.
    // Unmapping a sealed range is the operation sealing exists to prevent —
    // it leaves a hole that can be filled with a different mapping.
    if handler_sys_mseal::range_is_sealed(as_ref.identity(), base.as_u64(), len) {
        ctx.set_return(errno_ret(EPERM));
        return;
    }

    // `munmap` writes nothing. Linux `unmap_region` → `zap_pte_range` moves
    // each PTE's dirty bit onto its folio and leaves the folio in the
    // inode's page cache for the flusher. Here the unmap hands every dirty
    // page to its file's cache entry (`release_shared_file_page`), which
    // keeps the file open, and the writeback task commits it — or `msync`,
    // `fsync`, `sync` do, sooner. This syscall used to write them itself,
    // every cached page of every file in the range, one filesystem
    // operation per page with no scheduling point: seconds to minutes on
    // one CPU for a few thousand pages, with every task queued there
    // waiting behind it.

    // Linux reaches SysV accounting only through `shm_vm_ops.close`. Inspect
    // the affected VMA range while holding the same per-mm transaction used by
    // the punch. If no SysV VMA overlaps, a first shmat cannot publish one
    // until this unmap releases the transaction, so the global SysV owner and
    // attachment registries are unnecessary.
    let fast_result = as_ref.with_vma_transaction(|| {
        // SAFETY: the enclosing closure holds the VMA transaction through the
        // classification and, on the fast path, the structural punch.
        if unsafe {
            as_ref.range_intersects_perms_locked(base, len, RegionPerms::SYSV_SHM)
        } {
            None
        } else {
            Some(munmap_current_locked(&as_ref, base, len))
        }
    });
    if let Some(result) = fast_result {
        if result.is_ok() {
            left_dirty_pages_behind();
        }
        ctx.set_return(match result {
            Ok(()) => SyscallReturn::ok(0),
            Err(errno) => errno_ret(errno),
        });
        return;
    }

    let task = current_task_id();
    let lpid = task_to_pid_raw(task).unwrap_or(task);
    let as_key = shm_as_key(&as_ref);
    shm_register_as_owner(as_key, lpid);
    let shm_transaction = shm_mapping_transaction(as_key);
    let _shm_guard = shm_transaction.lock();
    let result: Result<(), i64> = as_ref.with_vma_transaction(|| {
        munmap_current_locked(&as_ref, base, len)?;
        // Keep SysV close accounting in the same VMA transaction as the
        // teardown, equivalent to Linux invoking a SysV VMA's close hook.
        shm_record_fixed_punch(as_key, base.as_u64(), base.as_u64() + len, lpid);
        Ok(())
    });
    match result {
        Ok(()) => {
            left_dirty_pages_behind();
            ctx.set_return(SyscallReturn::ok(0));
        }
        // EINVAL for a malformed range, ENOMEM when the teardown itself
        // could not be completed.
        Err(errno) => ctx.set_return(errno_ret(errno)),
    }
}

/// The native ring's base-only `munmap` closes a hugetlb VMA as it does a
/// base-page one, and the VMA's range policy goes with it (`vma_close` →
/// `mpol_put`).
#[cfg(feature = "native-ring")]
fn smoke_munmap_native_drops_hugetlb_policy() -> narf_kernel_test::TestResult {
    use crate::abi_test_support::*;
    const HUGE: u64 = 2 << 20;
    const MAP_PRIVATE_ANONYMOUS_HUGETLB: u64 = 0x02 | 0x20 | 0x4_0000;
    const MPOL_BIND: u64 = 2;
    let mut no_huge_pages = false;
    let result = with_setup(|| {
        install_test_address_space()?;
        let args = SyscallArgs {
            arg0: 0,
            arg1: HUGE,
            arg2: 3,
            arg3: MAP_PRIVATE_ANONYMOUS_HUGETLB,
            arg4: u64::MAX,
            arg5: 0,
        };
        let base = match call(Syscall::Mmap.raw(), args) {
            Some(base) if base > 0 => base as u64,
            _ => {
                no_huge_pages = true;
                return Ok(());
            }
        };
        let node0 = 1u64;
        let mbind = a4(base, HUGE, MPOL_BIND, &node0 as *const u64 as u64, 64);
        let scope = crate::handlers::__test_mbind_scope();
        let bound = || crate::handlers::__test_mbind_policy_at(scope, base).is_some();
        if call(Syscall::Mbind.raw(), mbind) != Some(0) || !bound() {
            return Err("mbind of a hugetlb VMA failed");
        }
        let space = current_address_space().ok_or("no test address space")?;
        if munmap_native_v1(&space, base).is_err() {
            return Err("the native munmap of a hugetlb VMA failed");
        }
        if bound() {
            return Err("the native munmap left the hugetlb VMA's policy");
        }
        Ok(())
    });
    if no_huge_pages {
        return narf_kernel_test::TestResult::Skip("no 2 MiB huge pages for MAP_HUGETLB");
    }
    result
}
#[cfg(feature = "native-ring")]
narf_kernel_test::kernel_test_in!("syscall_abi", smoke_munmap_native_drops_hugetlb_policy);

#[cfg(target_arch = "x86_64")]
mod tests {
    use super::*;
    use alloc::sync::Arc;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// glibc obtains an oversized PROT_NONE mapping for a secondary malloc
    /// arena, trims the unaligned prefix and suffix with two `munmap` calls,
    /// then enables the arena header with `mprotect`.  The old syscall ignored
    /// `len`: the prefix call removed the whole VMA, making both later calls
    /// fail and causing an unbounded 128 MiB allocation/retry loop in Qt.
    fn smoke_munmap_preserves_glibc_arena_middle() -> TestResult {
        const BASE: u64 = 0x0000_4080_1000_0000;
        const PAGES: u64 = 80;
        const PREFIX_PAGES: u64 = 8;
        const MIDDLE_PAGES: u64 = 40;

        let aspace = Arc::new(AddressSpace::empty());
        if aspace
            .map_region(Region {
                base: VirtAddr::new(BASE),
                len: PAGES * 4096,
                perms: RegionPerms(0),
                phys: alloc::vec![PhysAddr::new(0); PAGES as usize].into(),
            })
            .is_err()
        {
            return TestResult::Fail("could not register oversized arena VMA");
        }

        if munmap_core(&aspace, BASE, PREFIX_PAGES * 4096).is_err() {
            return TestResult::Fail("prefix munmap failed");
        }
        let middle_base = BASE + PREFIX_PAGES * 4096;
        let suffix_base = middle_base + MIDDLE_PAGES * 4096;
        if munmap_core(
            &aspace,
            suffix_base,
            (PAGES - PREFIX_PAGES - MIDDLE_PAGES) * 4096,
        )
        .is_err()
        {
            return TestResult::Fail("suffix munmap failed");
        }

        let regions = aspace.regions_snapshot();
        if regions.len() != 1
            || regions[0].base != VirtAddr::new(middle_base)
            || regions[0].len != MIDDLE_PAGES * 4096
        {
            return TestResult::Fail("arena trims did not preserve exactly the middle VMA");
        }

        // This is the operation that immediately follows the two trims in
        // glibc.  It must find the surviving PROT_NONE middle and split it.
        if mprotect_core(&aspace, VirtAddr::new(middle_base), 0x21_000, 0b011, None).is_err() {
            return TestResult::Fail("mprotect could not enable the retained arena header");
        }
        let enabled = aspace.lookup(VirtAddr::new(middle_base));
        if !enabled.is_some_and(|region| {
            region.len == 0x21_000
                && region
                    .perms
                    .contains(RegionPerms::READ | RegionPerms::WRITE)
        }) {
            return TestResult::Fail("arena header permissions were not applied");
        }

        // Linux rounds a non-page-multiple length upward.
        if munmap_core(&aspace, middle_base, 0x1_001).is_err()
            || aspace.lookup(VirtAddr::new(middle_base + 0x1000)).is_some()
            || aspace.lookup(VirtAddr::new(middle_base + 0x2000)).is_none()
        {
            return TestResult::Fail("munmap length was not rounded up to whole pages");
        }
        if munmap_core(&aspace, AddressSpace::USER_HALF_END, 4096).is_ok() {
            return TestResult::Fail("munmap accepted a range beyond the user address space");
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace", smoke_munmap_preserves_glibc_arena_middle);

    fn smoke_sysv_mapping_transaction_is_shared_per_mm() -> TestResult {
        let first = Arc::new(AddressSpace::empty());
        let second = Arc::new(AddressSpace::empty());
        let first_key = shm_as_key(&first);
        let second_key = shm_as_key(&second);
        let first_a = shm_mapping_transaction(first_key);
        let first_b = shm_mapping_transaction(first_key);
        let other = shm_mapping_transaction(second_key);
        let correct = Arc::ptr_eq(&first_a, &first_b) && !Arc::ptr_eq(&first_a, &other);
        if let Some(transactions) = SHM_MAPPING_TRANSACTIONS.lock().as_mut() {
            transactions.remove(&first_key);
            transactions.remove(&second_key);
        }
        if !correct {
            return TestResult::Fail(
                "CLONE_VM siblings did not share one per-mm SysV mapping transaction",
            );
        }
        TestResult::Pass
    }
    kernel_test_in!("userspace", smoke_sysv_mapping_transaction_is_shared_per_mm);
}
