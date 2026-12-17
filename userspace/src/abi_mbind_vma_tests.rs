// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Related Linux sources (v7.1-rc5, ecd997b0189a):
// - mm/mempolicy.c (`__mpol_equal`, `mbind_range`, `mpol_new`,
//   `mpol_set_nodemask`, `vma_dup_policy`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/mm/mempolicy.c
// - mm/vma.c (`vma_close`, `is_mergeable_vma`, `vma_merge_extend`),
//   mm/mremap.c (`move_vma`, `copy_vma`), mm/mmap.c (`brk`)
//   https://github.com/torvalds/linux/blob/v7.1-rc5/mm/vma.c
// Linux kernel credits: see LICENSES.md.

//! A range policy is a VMA's `vm_policy` and lives as long as the VMA:
//! `munmap`, a replacing `MAP_FIXED` mapping and a `brk` shrink take it, a
//! new mapping starts without one, and `mremap` carries it to where the VMA
//! goes. `mbind` and `mpol_equal` compare every field Linux compares.

use crate::abi_test_support::*;

const PAGE: u64 = 4096;
const PROT_READ_WRITE: u64 = 3;
const MAP_PRIVATE: u64 = 2;
const MAP_SHARED: u64 = 1;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MREMAP_MAYMOVE: u64 = 1;
const MREMAP_FIXED: u64 = 2;
const MREMAP_DONTUNMAP: u64 = 4;
const MPOL_PREFERRED: u64 = 1;
const MPOL_BIND: u64 = 2;
const MPOL_LOCAL: u64 = 4;
const MPOL_F_STATIC_NODES: u64 = 1 << 15;
const MPOL_F_RELATIVE_NODES: u64 = 1 << 14;
const NODE0: u64 = 1;

fn mmap(addr: u64, pages: u64, flags: u64, fd: u64) -> Result<u64, &'static str> {
    match call(
        Syscall::Mmap.raw(),
        SyscallArgs {
            arg0: addr,
            arg1: pages * PAGE,
            arg2: PROT_READ_WRITE,
            arg3: flags,
            arg4: fd,
            arg5: 0,
        },
    ) {
        Some(base) if base > 0 => Ok(base as u64),
        _ => Err("mmap failed"),
    }
}

fn anon(addr: u64, pages: u64, fixed: bool) -> Result<u64, &'static str> {
    let flags = MAP_PRIVATE | MAP_ANONYMOUS | if fixed { MAP_FIXED } else { 0 };
    mmap(addr, pages, flags, u64::MAX)
}

fn mbind(addr: u64, pages: u64, mode: u64, nodes: u64) -> Option<i64> {
    call(
        Syscall::Mbind.raw(),
        a4(addr, pages * PAGE, mode, &nodes as *const u64 as u64, 64),
    )
}

fn bound(addr: u64) -> bool {
    crate::handlers::__test_mbind_policy_at(crate::handlers::__test_mbind_scope(), addr).is_some()
}

/// Run `body` in an address space of its own.
fn with_space(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        install_test_address_space()?;
        body()
    })
}

/// `munmap` closes the VMAs and their policies go with them; a mapping made
/// there later has none. A `MAP_FIXED` mapping replaces the VMAs under it,
/// policies and all.
fn smoke_abi_mbind_policy_goes_with_the_vma() -> TestResult {
    with_space(|| {
        let base = anon(0, 4, false)?;
        if mbind(base, 4, MPOL_BIND, NODE0) != Some(0) || !bound(base + PAGE) {
            return Err("mbind of a mapping recorded no policy");
        }
        if call(Syscall::Munmap.raw(), a1(base + PAGE, PAGE)) != Some(0) {
            return Err("munmap failed");
        }
        if bound(base + PAGE) || !bound(base) || !bound(base + 2 * PAGE) {
            return Err("munmap did not take exactly its VMA's policy");
        }
        if anon(base + PAGE, 1, true)? != base + PAGE || bound(base + PAGE) {
            return Err("a new mapping took the policy of the one unmapped there");
        }
        if anon(base + 2 * PAGE, 1, true)? != base + 2 * PAGE || bound(base + 2 * PAGE) {
            return Err("a MAP_FIXED mapping kept the policy of the VMA it replaced");
        }
        if !bound(base) || !bound(base + 3 * PAGE) {
            return Err("a MAP_FIXED mapping took the policy of its neighbours");
        }
        let _ = call(Syscall::Munmap.raw(), a1(base, 4 * PAGE));
        if bound(base) || bound(base + 3 * PAGE) {
            return Err("munmap left a policy behind");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_policy_goes_with_the_vma);

/// `mremap` carries a VMA's policy with it: a move copies it to the new
/// place (`copy_vma` → `vma_dup_policy`) and closes the old VMA, growth in
/// place extends the VMA and its policy, a shrink unmaps the tail's, and
/// `MREMAP_DONTUNMAP` keeps the source VMA's.
fn smoke_abi_mbind_policy_follows_mremap() -> TestResult {
    let mremap = |old: u64, old_pages: u64, new_pages: u64, flags: u64, new: u64| {
        call(
            Syscall::Mremap.raw(),
            a4(old, old_pages * PAGE, new_pages * PAGE, flags, new),
        )
        .filter(|&result| result > 0)
        .map(|result| result as u64)
    };
    with_space(|| {
        let area = anon(0, 16, false)?;
        let _ = call(Syscall::Munmap.raw(), a1(area, 16 * PAGE));
        let base = anon(area, 2, true)?;
        if mbind(base, 2, MPOL_BIND, NODE0) != Some(0) {
            return Err("mbind failed");
        }
        if mremap(base, 2, 4, 0, 0) != Some(base) || !bound(base + 3 * PAGE) {
            return Err("growth in place did not extend the VMA's policy");
        }
        if mremap(base, 4, 3, 0, 0) != Some(base) || bound(base + 3 * PAGE) {
            return Err("a shrink left the tail's policy");
        }
        let target = area + 8 * PAGE;
        if mremap(base, 3, 3, MREMAP_MAYMOVE | MREMAP_FIXED, target) != Some(target) {
            return Err("mremap move failed");
        }
        if bound(base) || !bound(target) || !bound(target + 2 * PAGE) {
            return Err("a move did not carry the policy to the new place");
        }
        let kept = area + 4 * PAGE;
        if mremap(
            target,
            3,
            3,
            MREMAP_MAYMOVE | MREMAP_FIXED | MREMAP_DONTUNMAP,
            kept,
        ) != Some(kept)
        {
            return Err("MREMAP_DONTUNMAP failed");
        }
        if !bound(target) || !bound(kept + 2 * PAGE) {
            return Err("MREMAP_DONTUNMAP did not keep the source's and copy it");
        }
        let _ = call(Syscall::Munmap.raw(), a1(area, 16 * PAGE));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_policy_follows_mremap);

/// A `brk` shrink unmaps the tail and its policies; growth is a new VMA
/// without one.
fn smoke_abi_mbind_policy_follows_brk() -> TestResult {
    with_space(|| {
        let brk = |to: u64| call(Syscall::Brk.raw(), a0(to)).map(|v| v as u64);
        let base = brk(0).ok_or("brk(0) failed")?;
        if brk(base + 4 * PAGE) != Some(base + 4 * PAGE) {
            return Err("brk growth failed");
        }
        if mbind(base, 4, MPOL_BIND, NODE0) != Some(0) {
            return Err("mbind of the heap failed");
        }
        if brk(base + 2 * PAGE) != Some(base + 2 * PAGE) || bound(base + 3 * PAGE) {
            return Err("a brk shrink left the tail's policy");
        }
        if brk(base + 4 * PAGE) != Some(base + 4 * PAGE) || bound(base + 3 * PAGE) {
            return Err("brk growth took a policy");
        }
        if !bound(base) {
            return Err("brk took the policy of the heap it kept");
        }
        let _ = brk(base);
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_policy_follows_brk);

/// `mbind_range` splits a VMA for part of it unless `mpol_equal` finds its
/// policy already the new one, which a mapping refusing splits (a perf
/// ring) turns into `EINVAL`. `__mpol_equal` compares the mode, the mode
/// flags, the home node, the user's nodemask under a static or relative
/// flag, and the nodes in use; `MPOL_PREFERRED` without nodes is
/// `MPOL_LOCAL`.
fn smoke_abi_mbind_mpol_equal_is_exact() -> TestResult {
    use narf_linux_perf_uapi::{PerfEventAttr, PERF_COUNT_SW_DUMMY, PERF_TYPE_SOFTWARE};
    with_space(|| {
        let attr = PerfEventAttr {
            type_: PERF_TYPE_SOFTWARE,
            size: core::mem::size_of::<PerfEventAttr>() as u32,
            config: PERF_COUNT_SW_DUMMY,
            flags: 1, // disabled
            ..PerfEventAttr::default()
        };
        let fd = match call(
            Syscall::PerfEventOpen.raw(),
            a3(&attr as *const _ as u64, 0, -1i32 as u64, -1i32 as u64),
        ) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("perf_event_open(dummy) failed"),
        };
        let ring = mmap(0, 3, MAP_SHARED, fd)?;
        let part = |mode: u64, nodes: u64| mbind(ring + PAGE, 1, mode, nodes);
        let cases = [
            (
                MPOL_BIND,
                NODE0,
                MPOL_BIND | MPOL_F_STATIC_NODES,
                NODE0,
                false,
            ),
            (
                MPOL_BIND | MPOL_F_STATIC_NODES,
                NODE0,
                MPOL_BIND | MPOL_F_STATIC_NODES,
                NODE0,
                true,
            ),
            (
                MPOL_BIND | MPOL_F_STATIC_NODES,
                NODE0,
                MPOL_BIND | MPOL_F_RELATIVE_NODES,
                NODE0,
                false,
            ),
            (MPOL_BIND, NODE0, MPOL_PREFERRED, NODE0, false),
            (MPOL_PREFERRED, NODE0, MPOL_PREFERRED, NODE0, true),
            (MPOL_LOCAL, 0, MPOL_PREFERRED, 0, true),
            (MPOL_LOCAL, 0, MPOL_PREFERRED, NODE0, false),
        ];
        for (whole_mode, whole_nodes, mode, nodes, equal) in cases {
            if mbind(ring, 3, whole_mode, whole_nodes) != Some(0) {
                return Err("mbind of a whole ring failed");
            }
            let expected = if equal { 0 } else { EINVAL };
            if part(mode, nodes) != Some(expected) {
                return Err(if equal {
                    "mbind refused part of a ring whose policy mpol_equal finds equal"
                } else {
                    "mbind cut a ring whose policy mpol_equal finds different"
                });
            }
        }
        let _ = call(Syscall::Munmap.raw(), a1(ring, 3 * PAGE));
        let _ = call(Syscall::Close.raw(), a0(fd));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_mpol_equal_is_exact);

/// `do_mbind`: a range with a hole is EFAULT before anything is bound
/// (`queue_pages_range`), whatever the flags. `mbind_range` splits the VMAs
/// at the range's ends where the policy changes (`vma_modify_policy`), so
/// each policy is a VMA's: `mremap` of a range across the boundary is EFAULT
/// (`check_prep_vma`), a bound VMA moves with its policy, and a new mapping
/// next to it stays apart (`is_mergeable_vma`).
fn smoke_abi_mbind_splits_vmas() -> TestResult {
    let mremap = |old: u64, pages: u64, flags: u64, new: u64| {
        call(
            Syscall::Mremap.raw(),
            a4(old, pages * PAGE, pages * PAGE, flags, new),
        )
    };
    with_space(|| {
        let space = crate::handlers::current_address_space().ok_or("no test address space")?;
        let vmas = |lo: u64, hi: u64| {
            space
                .regions_metadata_snapshot()
                .iter()
                .filter(|r| r.base.as_u64() < hi && lo < r.base.as_u64() + r.len)
                .count()
        };
        let area = anon(0, 16, false)?;
        let _ = call(Syscall::Munmap.raw(), a1(area, 16 * PAGE));
        let base = anon(area, 3, true)?;
        if mbind(base + 2 * PAGE, 2, MPOL_BIND, NODE0) != Some(EFAULT) || bound(base + 2 * PAGE) {
            return Err("mbind over a hole was not EFAULT before binding anything");
        }
        if mbind(base + PAGE, 1, MPOL_BIND, NODE0) != Some(0) || !bound(base + PAGE) {
            return Err("mbind of the middle page failed");
        }
        if vmas(base, base + 3 * PAGE) != 3 {
            return Err("mbind did not split the VMA at its range's ends");
        }
        if mbind(base + PAGE, 1, MPOL_BIND, NODE0) != Some(0) || vmas(base, base + 3 * PAGE) != 3 {
            return Err("mbind of a VMA to the policy it has split something");
        }
        let target = area + 8 * PAGE;
        if mremap(base, 2, MREMAP_MAYMOVE | MREMAP_FIXED, target) != Some(EFAULT) {
            return Err("mremap across a policy boundary was not EFAULT");
        }
        if mremap(base + PAGE, 1, MREMAP_MAYMOVE | MREMAP_FIXED, target) != Some(target as i64) {
            return Err("mremap of the bound VMA failed");
        }
        if bound(base + PAGE) || !bound(target) {
            return Err("the bound VMA did not take its policy along");
        }
        if anon(target + PAGE, 1, true)? != target + PAGE || vmas(target, target + 2 * PAGE) != 2 {
            return Err("a new mapping merged into a bound VMA");
        }
        if bound(target + PAGE) {
            return Err("a new mapping next to a bound VMA took its policy");
        }
        let _ = call(Syscall::Munmap.raw(), a1(area, 16 * PAGE));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_splits_vmas);

/// `set_mempolicy_home_node` gives part of a VMA a home node through
/// `mbind_range`, which splits it there.
fn smoke_abi_mbind_home_node_splits_vmas() -> TestResult {
    with_space(|| {
        let space = crate::handlers::current_address_space().ok_or("no test address space")?;
        let base = anon(0, 3, false)?;
        let vmas = || {
            space
                .regions_metadata_snapshot()
                .iter()
                .filter(|r| r.base.as_u64() < base + 3 * PAGE && base < r.base.as_u64() + r.len)
                .count()
        };
        if mbind(base, 3, MPOL_BIND, NODE0) != Some(0) || vmas() != 1 {
            return Err("mbind of a whole VMA split it");
        }
        let home = call(
            Syscall::SetMempolicyHomeNode.raw(),
            a3(base + PAGE, PAGE, 0, 0),
        );
        if home != Some(0) || vmas() != 3 {
            return Err("set_mempolicy_home_node did not split the VMA at its range's ends");
        }
        let _ = call(Syscall::Munmap.raw(), a1(base, 3 * PAGE));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_home_node_splits_vmas);

/// `vma_modify_policy` merges what `mbind_range` changes with the VMAs next
/// to it once their policies are equal (`is_mergeable_vma` →
/// `mpol_equal`): `MPOL_DEFAULT` over a bound middle VMA, and the same
/// policy over the VMAs on either side, each make one VMA again.
fn smoke_abi_mbind_merges_vmas() -> TestResult {
    const MPOL_DEFAULT: u64 = 0;
    with_space(|| {
        let space = crate::handlers::current_address_space().ok_or("no test address space")?;
        let base = anon(0, 3, false)?;
        let vmas = || {
            space
                .regions_metadata_snapshot()
                .iter()
                .filter(|r| r.base.as_u64() < base + 3 * PAGE && base < r.base.as_u64() + r.len)
                .count()
        };
        if mbind(base + PAGE, 1, MPOL_BIND, NODE0) != Some(0) || vmas() != 3 {
            return Err("mbind of the middle page did not split the VMA");
        }
        if mbind(base + PAGE, 1, MPOL_DEFAULT, 0) != Some(0) || vmas() != 1 || bound(base + PAGE) {
            return Err("MPOL_DEFAULT over the bound VMA did not merge it back");
        }
        if mbind(base + PAGE, 1, MPOL_BIND, NODE0) != Some(0)
            || mbind(base, 1, MPOL_BIND, NODE0) != Some(0)
            || vmas() != 2
        {
            return Err("binding a neighbour to the same policy did not merge it");
        }
        if mbind(base + 2 * PAGE, 1, MPOL_BIND, NODE0) != Some(0) || vmas() != 1 {
            return Err("binding the last VMA to the same policy did not merge it");
        }
        let _ = call(Syscall::Munmap.raw(), a1(base, 3 * PAGE));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_merges_vmas);
