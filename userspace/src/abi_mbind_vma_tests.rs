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
const MPOL_DEFAULT: u64 = 0;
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

/// `kernel_move_pages`: `MPOL_MF_MOVE_ALL` needs `CAP_SYS_NICE` and works with
/// it. `do_pages_move` reports what is wrong with a page in its status, which is
/// no failure of the call, and stops at a node that is not there with the
/// statuses before it written.
fn smoke_abi_move_pages_flags_and_statuses() -> TestResult {
    const MPOL_MF_MOVE: u64 = 2;
    const MPOL_MF_MOVE_ALL: u64 = 4;
    const UNTOUCHED: i32 = 77;
    with_space(|| {
        let base = anon(0, 3, false)?;
        // The first page is there, the second was not touched, the third is not
        // mapped.
        if call(Syscall::Mlock2.raw(), a3(base, PAGE, 0, 0)) != Some(0)
            || call(Syscall::Munmap.raw(), a1(base + 2 * PAGE, PAGE)) != Some(0)
        {
            return Err("setup: mlock or munmap failed");
        }
        let pages = [base, base + PAGE, base + 2 * PAGE];
        let move_pages = |nodes: Option<&[i32; 3]>, flags: u64, status: &mut [i32; 3]| {
            *status = [UNTOUCHED; 3];
            call(
                Syscall::MovePages.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: 3,
                    arg2: pages.as_ptr() as u64,
                    arg3: nodes.map_or(0, |nodes| nodes.as_ptr() as u64),
                    arg4: status.as_mut_ptr() as u64,
                    arg5: flags,
                },
            )
        };
        let mut status = [0i32; 3];
        let absent = [ENOENT as i32, EFAULT as i32];
        if move_pages(None, 0, &mut status) != Some(0) || status[1..] != absent || status[0] < 0 {
            return Err("a query must tell a page not there from an address not mapped");
        }
        let here = [status[0]; 3];
        for flags in [MPOL_MF_MOVE, MPOL_MF_MOVE_ALL] {
            if move_pages(Some(&here), flags, &mut status) != Some(0)
                || status[0] != here[0]
                || status[1..] != absent
            {
                return Err("a page that is not there made move_pages fail");
            }
        }
        crate::handlers::__test_set_caps(FAKE_TASK, 0, 0);
        let refused = move_pages(Some(&here), MPOL_MF_MOVE_ALL, &mut status);
        crate::handlers::__test_set_caps(FAKE_TASK, u64::MAX, u64::MAX);
        if refused != Some(EPERM) {
            return Err("MPOL_MF_MOVE_ALL must need CAP_SYS_NICE");
        }
        for bad in [-1, i32::MAX] {
            let nodes = [here[0], bad, here[0]];
            if move_pages(Some(&nodes), MPOL_MF_MOVE, &mut status) != Some(ENODEV)
                || status != [here[0], UNTOUCHED, UNTOUCHED]
            {
                return Err("a node that is not there must end the call with ENODEV");
            }
        }
        // Node 63 is not on the machine, so the task may use no node of it.
        narf_scheduler::set_task_mems_allowed(FAKE_TASK, 1 << 63);
        let outside = move_pages(Some(&here), MPOL_MF_MOVE, &mut status);
        narf_scheduler::clear_task_mems_allowed(FAKE_TASK);
        if outside != Some(EACCES) || status != [UNTOUCHED; 3] {
            return Err("a node outside the cpuset must end the call with EACCES");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_move_pages_flags_and_statuses);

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

/// Neighbours with one policy are one range, whatever the order they were bound
/// in.
fn smoke_abi_mbind_joins_equal_neighbours() -> TestResult {
    with_space(|| {
        let base = anon(0, 8, false)?;
        for page in [0, 2, 1, 5, 4, 3, 7, 6] {
            if mbind(base + page * PAGE, 1, MPOL_BIND, NODE0) != Some(0) {
                return Err("mbind of a mapped page failed");
            }
        }
        let scope = crate::handlers::__test_mbind_scope();
        if crate::handlers::__test_mbind_range_count(scope) != 1 {
            return Err("neighbours with one policy were not joined");
        }
        let _ = call(Syscall::Munmap.raw(), a1(base, 8 * PAGE));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_joins_equal_neighbours);

/// A stack that grows keeps the policy and the seal of its lowest VMA for the new
/// pages (`expand_downwards`), and the mapping above is none of its business.
fn smoke_abi_mbind_policy_follows_a_growing_stack() -> TestResult {
    use narf_memory::{Region, RegionPerms, VirtAddr};
    with_space(|| {
        let space = crate::handlers::current_address_space().ok_or("no test address space")?;
        let base = anon(0, 8, false)?;
        // A guard page under one page of stack, with free room below.
        if call(Syscall::Munmap.raw(), a1(base, 7 * PAGE)) != Some(0) {
            return Err("setup: munmap failed");
        }
        let (guard, stack) = (base + 6 * PAGE, base + 7 * PAGE);
        space
            .map_region(Region {
                base: VirtAddr::new(guard),
                len: PAGE,
                perms: RegionPerms::STACK_GUARD | RegionPerms::LOCK_EXEMPT,
                phys: alloc::vec::Vec::new().into(),
            })
            .map_err(|_| "setup: no guard page")?;
        if mbind(stack, 1, MPOL_BIND, NODE0) != Some(0) || bound(guard) {
            return Err("mbind of the stack failed");
        }
        if call(Syscall::Mseal.raw(), a2(stack, PAGE, 0)) != Some(0) {
            return Err("mseal of the stack failed");
        }
        // SAFETY: the test's address space has a live root of its own, and the
        // allocator and the direct map are up.
        if unsafe { space.try_grow_stack(VirtAddr::new(guard - PAGE)) }.is_err() {
            return Err("the stack did not grow");
        }
        if !bound(guard) || !bound(guard - PAGE) || !bound(stack) {
            return Err("the grown part of a stack lost the stack's policy");
        }
        if bound(guard - 2 * PAGE) || bound(stack + PAGE) {
            return Err("the stack's policy reaches past the stack");
        }
        if call(Syscall::Munmap.raw(), a1(guard, PAGE)) != Some(EPERM) {
            return Err("the grown part of a sealed stack was not sealed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mbind_policy_follows_a_growing_stack
);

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

fn get_mempolicy(mode: &mut i32, nodes: u64, maxnode: u64, addr: u64, flags: u64) -> Option<i64> {
    call(
        Syscall::GetMempolicy.raw(),
        a4(mode as *mut i32 as u64, nodes, maxnode, addr, flags),
    )
}

/// `queue_pages_test_walk` runs whatever the flags: a hole in the range is
/// EFAULT and binds nothing. Going back to the default policy only needs one
/// mapping in the range (`MPOL_MF_DISCONTIG_OK`).
fn smoke_abi_mbind_needs_mapped_range() -> TestResult {
    with_space(|| {
        let base = anon(0, 4, false)?;
        if call(Syscall::Munmap.raw(), a1(base + 2 * PAGE, PAGE)) != Some(0) {
            return Err("munmap failed");
        }
        if mbind(base, 4, MPOL_BIND, NODE0) != Some(EFAULT) || bound(base) {
            return Err("mbind over a hole must be EFAULT and bind nothing");
        }
        if mbind(base + 2 * PAGE, 1, MPOL_BIND, NODE0) != Some(EFAULT) {
            return Err("mbind of an unmapped range must be EFAULT");
        }
        if mbind(base, 2, MPOL_BIND, NODE0) != Some(0) || !bound(base) {
            return Err("mbind of a mapped range failed");
        }
        if mbind(base, 4, MPOL_DEFAULT, 0) != Some(0) || bound(base) {
            return Err("MPOL_DEFAULT must pass over a hole");
        }
        if mbind(base + 2 * PAGE, 1, MPOL_DEFAULT, 0) != Some(EFAULT) {
            return Err("MPOL_DEFAULT of an unmapped range must be EFAULT");
        }
        // Nothing to bind, whatever the policy: `end == start` comes first.
        if mbind(base, 0, MPOL_BIND, 0) != Some(0) {
            return Err("mbind of no pages must return 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_needs_mapped_range);

/// `get_nodes`: `maxnode` is one more than the bits of the mask, a mask may be
/// larger than the kernel's as long as the rest is clear, and bits at and
/// beyond `maxnode - 1` do not count.
fn smoke_abi_mempolicy_maxnode_is_get_nodes() -> TestResult {
    with_setup(|| {
        let set = |mask: &[u64], maxnode: u64| {
            call(
                Syscall::SetMempolicy.raw(),
                a2(MPOL_BIND, mask.as_ptr() as u64, maxnode),
            )
        };
        let cases: [(&[u64], u64, i64, &'static str); 7] = [
            (&[1, 0, 0, 0], 257, 0, "a zero-padded mask was refused"),
            (
                &[1, 0, 1, 0],
                257,
                EINVAL,
                "a node beyond the kernel's was taken",
            ),
            (&[1 << 63], 65, EINVAL, "node 63 was taken"),
            (&[1], 2, 0, "maxnode 2 is a mask of one bit"),
            (&[1], 1, EINVAL, "maxnode 1 is an empty mask"),
            (
                &[(0b11 << 62) | 1],
                63,
                0,
                "bits past maxnode must not count",
            ),
            (&[1], 4096 * 8 + 2, EINVAL, "a mask over a page was taken"),
        ];
        for (mask, maxnode, expected, what) in cases {
            if set(mask, maxnode) != Some(expected) {
                return Err(what);
            }
        }
        // One less than no bits is a size over a page.
        if set(&[1], 0) != Some(EINVAL) {
            return Err("maxnode 0 with a mask must be EINVAL");
        }
        let _ = call(Syscall::SetMempolicy.raw(), a2(MPOL_DEFAULT, 0, 0));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mempolicy_maxnode_is_get_nodes);

/// `do_get_mempolicy` does not fall back to the task's policy for an address
/// without one, and it clears the user's words past the kernel's and reports a
/// mask it cannot write.
fn smoke_abi_get_mempolicy_addr_and_mask() -> TestResult {
    const MPOL_F_ADDR: u64 = 1 << 1;
    with_space(|| {
        let base = anon(0, 2, false)?;
        let task = [NODE0];
        if call(
            Syscall::SetMempolicy.raw(),
            a2(MPOL_BIND, task.as_ptr() as u64, 64),
        ) != Some(0)
            || mbind(base + PAGE, 1, MPOL_PREFERRED, NODE0) != Some(0)
        {
            return Err("setting the policies failed");
        }
        let mut mode = -1;
        let mut nodes = [u64::MAX; 4];
        let mask = nodes.as_mut_ptr() as u64;
        if get_mempolicy(&mut mode, mask, 129, base, MPOL_F_ADDR) != Some(0) {
            return Err("get_mempolicy(MPOL_F_ADDR) failed");
        }
        if mode != 0 || nodes != [0, 0, u64::MAX, u64::MAX] {
            return Err("an address without a policy must answer MPOL_DEFAULT and no nodes");
        }
        if get_mempolicy(&mut mode, mask, 65, base + PAGE, MPOL_F_ADDR) != Some(0)
            || mode != MPOL_PREFERRED as i32
            || nodes[0] != NODE0
        {
            return Err("an address with a policy must answer it");
        }
        if get_mempolicy(&mut mode, 0, 0, 0, 0) != Some(0) || mode != MPOL_BIND as i32 {
            return Err("the task's own policy is what a query without an address answers");
        }
        if get_mempolicy(&mut mode, 1 << 48, 64, 0, 0) != Some(EFAULT) {
            return Err("a mask that cannot be written must be EFAULT");
        }
        let _ = call(Syscall::SetMempolicy.raw(), a2(MPOL_DEFAULT, 0, 0));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_get_mempolicy_addr_and_mask);

/// An interleaved page of a file goes by its offset in the file, wherever and
/// however often the file is mapped (`get_vma_policy`); private anonymous
/// memory goes by its page number.
fn smoke_abi_mempolicy_interleaves_files_by_offset() -> TestResult {
    const MPOL_INTERLEAVE: u64 = 3;
    let position = |va: u64| {
        crate::handlers::publish_mempolicy_for_fault(va);
        let position = narf_memory::mempolicy_active().interleave_index;
        crate::handlers::clear_mempolicy_for_fault();
        position
    };
    with_space(|| {
        let shared = mmap(0, 4, MAP_SHARED | MAP_ANONYMOUS, u64::MAX)?;
        let private = anon(0, 4, false)?;
        let nodes = [NODE0];
        if call(
            Syscall::SetMempolicy.raw(),
            a2(MPOL_INTERLEAVE, nodes.as_ptr() as u64, 64),
        ) != Some(0)
        {
            return Err("set_mempolicy failed");
        }
        let seen = [
            position(shared),
            position(shared + 3 * PAGE),
            position(private + PAGE),
        ];
        // Cut off the first page: the rest keeps its places in the file.
        let cut = call(Syscall::Munmap.raw(), a1(shared, PAGE));
        let after = position(shared + 3 * PAGE);
        let _ = call(Syscall::SetMempolicy.raw(), a2(MPOL_DEFAULT, 0, 0));
        if seen != [0, 3, private / PAGE + 1] {
            return Err("an interleaved page did not go by its place in the mapping");
        }
        if cut != Some(0) || after != 3 {
            return Err("cutting the mapping moved the pages' places in the file");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mempolicy_interleaves_files_by_offset
);

/// A page-cache page takes the task's running interleave position, as Linux's
/// `interleave_nodes` for a page without a mapping; a shared-memory page goes
/// by its own place and leaves that position alone.
fn smoke_abi_mempolicy_cache_page_takes_task_position() -> TestResult {
    const MPOL_INTERLEAVE: u64 = 3;
    with_setup(|| {
        let nodes = [NODE0];
        if call(
            Syscall::SetMempolicy.raw(),
            a2(MPOL_INTERLEAVE, nodes.as_ptr() as u64, 64),
        ) != Some(0)
        {
            return Err("set_mempolicy failed");
        }
        let position = || crate::handlers::__test_interleave_index(FAKE_TASK);
        let start = position();
        let cache = narf_memory::alloc_cache_frame();
        let after_cache = position();
        let shared = narf_memory::alloc_shared_anonymous_frame(None, 7);
        let after_shared = position();
        let _ = call(Syscall::SetMempolicy.raw(), a2(MPOL_DEFAULT, 0, 0));
        let got = cache.is_ok() && shared.is_ok();
        for frame in [cache, shared].into_iter().flatten() {
            narf_memory::free_frame(frame);
        }
        if !got {
            return Err("an interleaved allocation failed");
        }
        if after_cache != start.map(|index| index + 1) {
            return Err("a page-cache page must move the task's interleave position on");
        }
        if after_shared != after_cache {
            return Err("a shared-memory page must not use the task's interleave position");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mempolicy_cache_page_takes_task_position
);

/// When some nodes are full, only a task that can have memory there is killed for
/// it (`oom_cpuset_eligible`): one whose own binding has none of them is spared, one
/// without a binding is not.
fn smoke_abi_mempolicy_oom_spares_tasks_of_other_nodes() -> TestResult {
    use narf_memory::reclaim::Constraint;
    with_setup(|| {
        let may_die = |nodes| crate::oom::may_use_nodes(FAKE_TASK, Constraint::MemoryPolicy(nodes));
        let unbound = may_die(NODE0 << 5);
        let nodes = [NODE0];
        let set = call(
            Syscall::SetMempolicy.raw(),
            a2(MPOL_BIND, nodes.as_ptr() as u64, 64),
        );
        let (same, other) = (may_die(NODE0), may_die(NODE0 << 5));
        let machine = crate::oom::may_use_nodes(FAKE_TASK, Constraint::None);
        let _ = call(Syscall::SetMempolicy.raw(), a2(MPOL_DEFAULT, 0, 0));
        if set != Some(0) {
            return Err("set_mempolicy(MPOL_BIND) failed");
        }
        if !unbound || !same || !machine {
            return Err("a task that can have memory on the full nodes is spared");
        }
        if other {
            return Err("a task bound to other nodes is killed for the full ones");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mempolicy_oom_spares_tasks_of_other_nodes
);

/// The task's binding places page-cache pages, shared anonymous ones and the
/// private copies of a file too, not only private anonymous ones.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_mempolicy_binds_cache_and_shared_pages() -> TestResult {
    if !narf_memory::is_numa_aware() || narf_memory::node_free(1) < 8 {
        return TestResult::Skip("requires two NUMA memory nodes");
    }
    let node_of = |frame: narf_memory::PhysFrame| {
        crate::handlers::__test_node_of_phys(frame.start_address().raw())
    };
    // Kept, as the ones below.
    let known = narf_memory::alloc_frame_on_strict(1).map(node_of);
    if known != Ok(1) {
        return TestResult::Skip("another test left a different memory topology");
    }
    with_setup(|| {
        let nodes = [NODE0 << 1];
        if call(
            Syscall::SetMempolicy.raw(),
            a2(MPOL_BIND, nodes.as_ptr() as u64, 64),
        ) != Some(0)
        {
            return Err("set_mempolicy(MPOL_BIND, node 1) failed");
        }
        let frames = [
            narf_memory::alloc_cache_frame(),
            narf_memory::alloc_shared_anonymous_frame(None, 0),
            narf_memory::alloc_private_file_frame(u64::MAX, 0x1000),
            narf_memory::alloc_new_mapping_frame(None, 0, true),
        ];
        let _ = call(Syscall::SetMempolicy.raw(), a2(MPOL_DEFAULT, 0, 0));
        // `MAP_POPULATE` of a private mapping of a tmpfs file that has a policy.
        let own = narf_memory::RangePolicy {
            mode: MPOL_BIND as u32,
            nodemask: nodes[0],
            home_node: u32::MAX,
        };
        let by_file = narf_memory::alloc_new_mapping_frame(Some(own), 0, true).map(node_of);
        if by_file != Ok(1) {
            return Err("a private copy filled at mmap ignored the file's own policy");
        }
        // Where each came from, by its address. Free counts would also move
        // with what other CPUs allocate meanwhile.
        let nodes = frames.map(|frame| frame.map(node_of));
        // The frames stay allocated: the ACPI parser smokes change the live
        // SRAT, after which a free could go to the wrong node's zone.
        if nodes.iter().any(Result::is_err) {
            return Err("a bound allocation failed");
        }
        if nodes != [Ok(1); 4] {
            return Err("a page of a file or of shared memory ignored the task's binding");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mempolicy_binds_cache_and_shared_pages
);

/// `shmem_set_policy`: a policy bound to a mapping of shared memory belongs to
/// the file. Another mapping of the same pages answers it, one of other pages
/// does not, and it outlives the mapping it was set through.
fn smoke_abi_mbind_shared_memory_policy_is_the_files() -> TestResult {
    const MPOL_F_ADDR: u64 = 1 << 1;
    with_space(|| {
        let base = mmap(0, 4, MAP_SHARED | MAP_ANONYMOUS, u64::MAX)?;
        // `old_len == 0` maps the same pages of the file a second time.
        let alias = match call(
            Syscall::Mremap.raw(),
            a4(base, 0, 4 * PAGE, MREMAP_MAYMOVE, 0),
        ) {
            Some(alias) if alias > 0 => alias as u64,
            _ => return Err("mremap could not map shared memory again"),
        };
        let mode_at = |va: u64| {
            let mut mode = -1;
            let done = get_mempolicy(&mut mode, 0, 0, va, MPOL_F_ADDR);
            (done == Some(0)).then_some(mode)
        };
        if mbind(base + PAGE, 1, MPOL_BIND, NODE0) != Some(0) {
            return Err("mbind of shared memory failed");
        }
        if mode_at(alias + PAGE) != Some(MPOL_BIND as i32) || mode_at(alias) != Some(0) {
            return Err("another mapping of the file must follow its policy, by page");
        }
        if call(Syscall::Munmap.raw(), a1(base, 4 * PAGE)) != Some(0) {
            return Err("munmap failed");
        }
        if mode_at(alias + PAGE) != Some(MPOL_BIND as i32) {
            return Err("the file's policy must outlive the mapping it was set through");
        }
        if mbind(alias, 4, MPOL_DEFAULT, 0) != Some(0) || mode_at(alias + PAGE) != Some(0) {
            return Err("MPOL_DEFAULT must take the file's policy away");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_mbind_shared_memory_policy_is_the_files
);

/// `strictly_unmovable`: MPOL_MF_STRICT without a MOVE flag refuses a range
/// with a page outside the mask with EIO, and binds none of it. A page inside
/// the mask, or none yet, is no reason to refuse.
fn smoke_abi_mbind_strict_binds_all_or_nothing() -> TestResult {
    const MPOL_MF_STRICT: u64 = 1;
    const MAP_POPULATE: u64 = 0x8000;
    with_space(|| {
        let strict = |base: u64, mode: u64, mask: &[u64; 1]| {
            call(
                Syscall::Mbind.raw(),
                SyscallArgs {
                    arg0: base,
                    arg1: 3 * PAGE,
                    arg2: mode,
                    arg3: mask.as_ptr() as u64,
                    arg4: 64,
                    arg5: MPOL_MF_STRICT,
                },
            )
        };
        let every = [(1u64 << narf_memory::FRAME_MAX_NUMA_NODES) - 1];
        // MPOL_LOCAL comes without nodes, so any page is outside its mask.
        let empty = anon(0, 3, false)?;
        if strict(empty, MPOL_LOCAL, &[0]) != Some(0) || !bound(empty) {
            return Err("a range without pages has none in the wrong place");
        }
        let flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE;
        let base = mmap(0, 3, flags, u64::MAX)?;
        if strict(base, MPOL_PREFERRED, &every) != Some(0) || !bound(base) {
            return Err("pages inside the mask must not refuse the call");
        }
        if mbind(base, 3, MPOL_DEFAULT, 0) != Some(0) {
            return Err("taking the policy away failed");
        }
        if strict(base, MPOL_LOCAL, &[0]) != Some(EIO) {
            return Err("a page outside the mask must be EIO");
        }
        if bound(base) || bound(base + PAGE) || bound(base + 2 * PAGE) {
            return Err("a refused mbind must bind nothing");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_strict_binds_all_or_nothing);

/// A memfd is a tmpfs file with a policy of its own: bound through one mapping
/// it holds for another, in the file and not in the mapping.
fn smoke_abi_mbind_memfd_policy_is_the_files() -> TestResult {
    const MPOL_F_ADDR: u64 = 1 << 1;
    with_space(|| {
        let name = b"policy\0";
        let fd = match call(Syscall::MemfdCreate.raw(), a1(name.as_ptr() as u64, 0)) {
            Some(fd) if fd >= 0 => fd as u64,
            _ => return Err("memfd_create failed"),
        };
        if call(Syscall::Ftruncate.raw(), a1(fd, 4 * PAGE)) != Some(0) {
            return Err("ftruncate failed");
        }
        let first = mmap(0, 4, MAP_SHARED, fd)?;
        let second = mmap(0, 4, MAP_SHARED, fd)?;
        let _ = call(Syscall::Close.raw(), a0(fd));
        if mbind(first + PAGE, 2, MPOL_BIND, NODE0) != Some(0) {
            return Err("mbind of a memfd failed");
        }
        let mode_at = |va: u64| {
            let mut mode = -1;
            let done = get_mempolicy(&mut mode, 0, 0, va, MPOL_F_ADDR);
            (done == Some(0)).then_some(mode)
        };
        if mode_at(second) != Some(0)
            || mode_at(second + PAGE) != Some(MPOL_BIND as i32)
            || mode_at(second + 2 * PAGE) != Some(MPOL_BIND as i32)
            || mode_at(second + 3 * PAGE) != Some(0)
        {
            return Err("another mapping of the memfd must follow its policy, by page");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_memfd_policy_is_the_files);

/// Equal neighbours are one range, however they came about, so binding a file
/// page by page takes no more memory than binding it in one go; and a range
/// over many others replaces them all.
fn smoke_shared_policy_joins_equal_neighbours() -> TestResult {
    let policy = |nodemask| {
        Some(narf_memory::RangePolicy {
            mode: MPOL_BIND as u32,
            nodemask,
            home_node: u32::MAX,
        })
    };
    let file = narf_memory::SharedPolicy::new();
    for index in (0..64).step_by(2).chain((1..64).step_by(2)) {
        if file.set(index, index + 1, policy(1)).is_err() {
            return TestResult::Fail("setting a page's policy failed");
        }
    }
    if file.range_count() != 1 {
        return TestResult::Fail("equal neighbours must become one range");
    }
    for index in (0..64).step_by(2) {
        if file.set(index, index + 1, policy(2)).is_err() {
            return TestResult::Fail("setting a page's policy failed");
        }
    }
    if file.range_count() != 64 {
        return TestResult::Fail("every other page must be a range of its own");
    }
    if file.set(1, 63, None).is_err() || file.range_count() != 2 {
        return TestResult::Fail("taking the policies away must leave the two ends");
    }
    let ends = [0, 1, 62, 63].map(|index| file.at(index).map(|p| p.nodemask));
    if ends != [Some(2), None, None, Some(1)] {
        return TestResult::Fail("the ends must keep their policies");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi", smoke_shared_policy_joins_equal_neighbours);

/// `mpol_set_shared_policy` cuts what it overlaps and nothing else.
fn smoke_shared_policy_ranges() -> TestResult {
    let policy = |nodemask| {
        Some(narf_memory::RangePolicy {
            mode: MPOL_BIND as u32,
            nodemask,
            home_node: u32::MAX,
        })
    };
    let file = narf_memory::SharedPolicy::new();
    let set = [
        file.set(0, 10, policy(1)),
        file.set(20, 30, policy(2)),
        file.set(4, 6, policy(4)),
        file.set(8, 22, None),
    ];
    if set.iter().any(Result::is_err) {
        return TestResult::Fail("setting a policy failed");
    }
    let seen: [Option<u64>; 8] =
        [0, 3, 4, 5, 6, 8, 21, 22].map(|index| file.at(index).map(|p| p.nodemask));
    if seen
        != [
            Some(1),
            Some(1),
            Some(4),
            Some(4),
            Some(1),
            None,
            None,
            Some(2),
        ]
        || file.at(30).is_some()
    {
        return TestResult::Fail("a new range must cut the ones it overlaps");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi", smoke_shared_policy_ranges);
