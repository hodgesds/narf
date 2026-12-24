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

/// `queue_pages_range`: a hole in the range is `EFAULT`, which `MPOL_DEFAULT`
/// is only for a range with nothing mapped. Neighbours with one policy are one
/// range, whatever the order they were bound in.
fn smoke_abi_mbind_needs_a_mapping_and_joins() -> TestResult {
    const MPOL_DEFAULT: u64 = 0;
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
        if call(Syscall::Munmap.raw(), a1(base + 4 * PAGE, 4 * PAGE)) != Some(0) {
            return Err("munmap failed");
        }
        if mbind(base, 5, MPOL_BIND, NODE0) != Some(EFAULT) || bound(base + 4 * PAGE) {
            return Err("mbind of a range with a hole was not EFAULT");
        }
        if mbind(base + 4 * PAGE, 1, MPOL_DEFAULT, 0) != Some(EFAULT) {
            return Err("MPOL_DEFAULT with nothing mapped was not EFAULT");
        }
        if mbind(base, 5, MPOL_DEFAULT, 0) != Some(0) || bound(base) {
            return Err("MPOL_DEFAULT across a hole failed");
        }
        let _ = call(Syscall::Munmap.raw(), a1(base, 4 * PAGE));
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mbind_needs_a_mapping_and_joins);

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
