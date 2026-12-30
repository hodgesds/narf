// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What bounds the mappings of a process: `vm.max_map_count`, `RLIMIT_AS` and
//! `RLIMIT_DATA`, with the errnos of the calls that add, split or change them.

use alloc::sync::Arc;

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, RegionPerms, VirtAddr};

use crate::abi_test_support::*;

const PAGE: u64 = 4096;
const PROT_NONE: u64 = 0;
const PROT_READ: u64 = 1;
const PROT_RW: u64 = 3;
const MAP_SHARED: u64 = 0x01;
const MAP_PRIVATE: u64 = 0x02;
const MAP_FIXED: u64 = 0x10;
const MAP_ANONYMOUS: u64 = 0x20;
const MAP_NORESERVE: u64 = 0x4000;
const MREMAP_MAYMOVE: u64 = 1;
const RLIMIT_DATA: usize = 2;
const RLIMIT_AS: usize = 9;

static LIMITED_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);

fn lookup_test_as() -> Option<Arc<AddressSpace>> {
    LIMITED_AS.lock().clone()
}

/// Run `body` in an address space of its own, with the limits as they are at
/// boot, and put them back.
fn with_space(body: impl FnOnce(&Arc<AddressSpace>) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        // SAFETY: kernel tests run with paging enabled; the new root inherits
        // only the kernel half and LIMITED_AS owns it for the whole body.
        let space = unsafe { AddressSpace::new_for_user() }
            .map(Arc::new)
            .map_err(|_| "failed to create the test address space")?;
        crate::tests::set_parent_as(&LIMITED_AS, Some(Arc::clone(&space)));
        crate::handlers::install_address_space_lookup(lookup_test_as);
        let map_count = narf_memory::max_map_count();
        let result = body(&space);
        narf_memory::set_max_map_count(map_count);
        set_limit(RLIMIT_AS, u64::MAX);
        set_limit(RLIMIT_DATA, u64::MAX);
        crate::handlers::restore_address_space_lookup(None);
        crate::tests::set_parent_as(&LIMITED_AS, None);
        result
    })
}

fn set_limit(resource: usize, bytes: u64) {
    crate::handlers::__test_set_rlimit(FAKE_TASK, resource, bytes, u64::MAX);
}

fn map(addr: u64, len: u64, prot: u64, flags: u64, fd: u64) -> i64 {
    call(
        Syscall::Mmap.raw(),
        SyscallArgs {
            arg0: addr,
            arg1: len,
            arg2: prot,
            arg3: flags,
            arg4: fd,
            arg5: 0,
        },
    )
    .unwrap_or(-1)
}

fn map_anonymous(pages: u64, prot: u64) -> i64 {
    map(0, pages * PAGE, prot, MAP_PRIVATE | MAP_ANONYMOUS, u64::MAX)
}

fn unmap(addr: u64, pages: u64) -> Option<i64> {
    call(Syscall::Munmap.raw(), a1(addr, pages * PAGE))
}

fn protect(addr: u64, pages: u64, prot: u64) -> Option<i64> {
    call(Syscall::MProtect.raw(), a2(addr, pages * PAGE, prot))
}

/// Puts `vm.overcommit_*` back.
pub(crate) struct Overcommit {
    mode: u8,
    ratio: i32,
    kbytes: u64,
}

impl Overcommit {
    /// Mode 2, with room for `pages` more.
    pub(crate) fn never(pages: u64) -> Self {
        use narf_memory::commit;

        let was = Self {
            mode: narf_memory::reclaim::overcommit_mode() as u8,
            ratio: commit::overcommit_ratio(),
            kbytes: commit::overcommit_kbytes(),
        };
        Self::leave(pages);
        narf_memory::reclaim::set_overcommit_mode(2);
        was
    }

    /// Room for `pages` more than there are now, for a task without rights.
    pub(crate) fn leave(pages: u64) {
        use narf_memory::commit;

        let pages = (commit::memory_committed() + pages)
            .saturating_sub(narf_memory::swap::total_swap_pages())
            .max(1);
        commit::set_overcommit_kbytes(pages * 4 + commit::admin_reserve_kbytes());
    }
}

impl Drop for Overcommit {
    fn drop(&mut self) {
        use narf_memory::commit;

        match self.kbytes {
            0 => commit::set_overcommit_ratio(self.ratio),
            kbytes => commit::set_overcommit_kbytes(kbytes),
        }
        narf_memory::reclaim::set_overcommit_mode(self.mode);
    }
}

/// `vm.overcommit_memory` 2: each call that lets a program fill more pages asks for
/// them, a refusal is `ENOMEM` and changes nothing, and what goes is given back.
fn smoke_abi_map_limits_overcommit_never() -> TestResult {
    // A CPU keeps less than this to itself.
    let quarter = (narf_memory::commit::batch() as u64 * 2).max(1024);
    let room = quarter * 4;
    with_space(|space| {
        let _settings = Overcommit::never(room);
        let held = |pages: u64| space.committed_pages() == pages;
        let first = map_anonymous(2 * quarter, PROT_RW);
        if first <= 0 || !held(2 * quarter) {
            return Err("mmap below the limit failed or was not counted");
        }
        let first = first as u64;
        let private = MAP_PRIVATE | MAP_ANONYMOUS;
        let no_reserve = private | MAP_NORESERVE;
        if map(0, 2 * room * PAGE, PROT_RW, private, u64::MAX) != ENOMEM
            || map(0, 2 * room * PAGE, PROT_RW, no_reserve, u64::MAX) != ENOMEM
            || !held(2 * quarter)
        {
            return Err("mmap above the limit was not ENOMEM");
        }
        // Shared memory counts with its object, not with the mapping.
        let shared = MAP_SHARED | MAP_ANONYMOUS;
        if map(0, 2 * room * PAGE, PROT_READ, shared, u64::MAX) != ENOMEM {
            return Err("shared memory above the limit was not ENOMEM");
        }
        let small = map(0, 4 * PAGE, PROT_RW, shared, u64::MAX);
        if small <= 0 || !held(2 * quarter) || unmap(small as u64, 4) != Some(0) {
            return Err("shared memory below the limit failed or counts twice");
        }
        // Pages that nobody can write cost nothing until somebody can.
        let reserved = map_anonymous(2 * room, PROT_NONE);
        if reserved <= 0 || !held(2 * quarter) {
            return Err("a mapping without access was counted");
        }
        let reserved = reserved as u64;
        if protect(reserved, 2 * room, PROT_RW) != Some(ENOMEM) || !held(2 * quarter) {
            return Err("mprotect above the limit was not ENOMEM");
        }
        if protect(reserved, quarter, PROT_RW) != Some(0) || !held(3 * quarter) {
            return Err("mprotect of a part was not counted");
        }
        if protect(reserved, quarter, PROT_READ) != Some(0) || !held(2 * quarter) {
            return Err("a mapping without a page kept its part as read-only");
        }
        let grown = a3(first, 2 * quarter * PAGE, 3 * room * PAGE, MREMAP_MAYMOVE);
        if call(Syscall::Mremap.raw(), grown) != Some(ENOMEM) || !held(2 * quarter) {
            return Err("mremap above the limit was not ENOMEM");
        }
        // What a fixed mapping replaces makes room for it.
        let fixed = private | MAP_FIXED;
        let replaced = map(first, 2 * quarter * PAGE, PROT_RW, fixed, u64::MAX);
        if replaced != first as i64 || !held(2 * quarter) {
            return Err("a mapping in place of another was counted twice");
        }
        if map(first, 2 * room * PAGE, PROT_RW, fixed, u64::MAX) != ENOMEM
            || space.lookup(VirtAddr::new(first)).is_none()
        {
            return Err("a refused MAP_FIXED took the mapping that was there");
        }
        let heap = call(Syscall::Brk.raw(), a0(0)).ok_or("brk query failed")?;
        if call(Syscall::Brk.raw(), a0(heap as u64 + 2 * room * PAGE)) != Some(heap) {
            return Err("brk grew the heap above the limit");
        }
        if call(Syscall::Brk.raw(), a0(heap as u64 + PAGE)) != Some(heap + PAGE as i64)
            || !held(2 * quarter + 1)
        {
            return Err("a page of the heap was not counted");
        }
        if call(Syscall::Brk.raw(), a0(heap as u64)) != Some(heap)
            || unmap(first, 2 * quarter) != Some(0)
            || !held(0)
        {
            return Err("what was unmapped still counts");
        }
        narf_memory::reclaim::set_overcommit_mode(1);
        if map(0, quarter * PAGE, PROT_RW, no_reserve, u64::MAX) <= 0 || !held(0) {
            return Err("MAP_NORESERVE was counted although it may be honoured");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/map_limits",
    smoke_abi_map_limits_overcommit_never
);

/// "Too many mappings?" in every call that adds one, and never in one that only
/// takes some away.
fn smoke_abi_map_limits_map_count_errnos() -> TestResult {
    const LIMIT: u64 = 8;
    with_space(|space| {
        let heap = call(Syscall::Brk.raw(), a0(0)).ok_or("brk query failed")?;
        narf_memory::set_max_map_count(LIMIT);
        let first = map_anonymous(3, PROT_RW);
        if first <= 0 {
            return Err("the first mapping failed");
        }
        // Alternating access: no two neighbours are one mapping. `do_mmap` asks
        // for `map_count > max`, so there can be one more than the limit.
        for i in 0..LIMIT {
            let prot = if i % 2 == 0 { PROT_NONE } else { PROT_READ };
            if map_anonymous(1, prot) <= 0 {
                return Err("mmap below the limit failed");
            }
        }
        if map_anonymous(1, PROT_NONE) != ENOMEM {
            return Err("mmap above the limit was not ENOMEM");
        }
        let first = first as u64;
        let middle = first + PAGE;
        let fixed = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
        if map(middle, PAGE, PROT_READ, fixed, u64::MAX) != ENOMEM {
            return Err("MAP_FIXED above the limit was not ENOMEM");
        }
        if unmap(middle, 1) != Some(ENOMEM) {
            return Err("a munmap that splits at the limit was not ENOMEM");
        }
        if protect(middle, 1, PROT_READ) != Some(ENOMEM) {
            return Err("an mprotect that splits at the limit was not ENOMEM");
        }
        let grown = a3(first, 3 * PAGE, 4 * PAGE, MREMAP_MAYMOVE);
        if call(Syscall::Mremap.raw(), grown) != Some(ENOMEM) {
            return Err("an mremap that moves at the limit was not ENOMEM");
        }
        if call(Syscall::Brk.raw(), a0(heap as u64 + PAGE)) != Some(heap) {
            return Err("brk grew the heap above the limit");
        }
        if space.regions_snapshot().len() as u64 != LIMIT + 1
            || space.lookup(VirtAddr::new(first)).map(|region| region.len) != Some(3 * PAGE)
        {
            return Err("a refused call changed the mappings");
        }
        if protect(first, 3, PROT_READ) != Some(0) || unmap(first + 2 * PAGE, 1) != Some(0) {
            return Err("a call that adds no mapping failed at the limit");
        }
        // `mremap` wants four to spare.
        if unmap(first + 3 * PAGE, 5) != Some(0) {
            return Err("munmap of whole mappings failed at the limit");
        }
        let grown = a3(first, 2 * PAGE, 9 * PAGE, MREMAP_MAYMOVE);
        if !matches!(call(Syscall::Mremap.raw(), grown), Some(moved) if moved > 0) {
            return Err("mremap with four mappings to spare failed");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/map_limits",
    smoke_abi_map_limits_map_count_errnos
);

/// Pieces of one reservation made writable one after the other, as an allocator
/// grows its heap, stay one mapping for the limit.
fn smoke_abi_map_limits_growing_heap_is_one_mapping() -> TestResult {
    const PAGES: u64 = 256;
    with_space(|space| {
        narf_memory::set_max_map_count(8);
        let base = map_anonymous(PAGES, PROT_NONE);
        if base <= 0 {
            return Err("the reservation failed");
        }
        let base = base as u64;
        for page in 0..PAGES {
            if protect(base + page * PAGE, 1, PROT_RW) != Some(0) {
                return Err("mprotect of the next piece failed");
            }
        }
        let writable = |page: u64| {
            space
                .lookup(VirtAddr::new(base + page * PAGE))
                .is_some_and(|region| region.perms.contains(RegionPerms::WRITE))
        };
        if !(0..PAGES).all(writable) {
            return Err("a page of the heap did not get its access");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/map_limits",
    smoke_abi_map_limits_growing_heap_is_one_mapping
);

/// `may_expand_vm`: every kind of mapping counts for `RLIMIT_AS`, and one that
/// replaces another counts for the difference.
fn smoke_abi_map_limits_rlimit_as() -> TestResult {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    with_space(|space| {
        set_limit(RLIMIT_AS, 8 * PAGE);
        let private = map_anonymous(4, PROT_RW);
        if private <= 0 || map_anonymous(5, PROT_NONE) != ENOMEM {
            return Err("a private mapping past RLIMIT_AS was not ENOMEM");
        }
        let shared = MAP_SHARED | MAP_ANONYMOUS;
        if map(0, 5 * PAGE, PROT_RW, shared, u64::MAX) != ENOMEM {
            return Err("a shared mapping past RLIMIT_AS was not ENOMEM");
        }
        let id = call(Syscall::Shmget.raw(), a2(0, 5 * PAGE, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        let refused = call(Syscall::Shmat.raw(), a2(id, 0, 0));
        set_limit(RLIMIT_AS, 9 * PAGE);
        let attached = call(Syscall::Shmat.raw(), a2(id, 0, 0));
        if let Some(at) = attached.filter(|at| *at > 0) {
            let _ = call(Syscall::Shmdt.raw(), a0(at as u64));
        }
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        if refused != Some(ENOMEM) {
            return Err("shmat past RLIMIT_AS was not ENOMEM");
        }
        if !matches!(attached, Some(at) if at > 0) {
            return Err("shmat within RLIMIT_AS failed");
        }

        set_limit(RLIMIT_AS, 4 * PAGE);
        let private = private as u64;
        let fixed = MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED;
        if map(private, 5 * PAGE, PROT_READ, fixed, u64::MAX) != ENOMEM {
            return Err("MAP_FIXED past RLIMIT_AS was not ENOMEM");
        }
        if !space
            .lookup(VirtAddr::new(private))
            .is_some_and(|region| region.perms.contains(RegionPerms::WRITE))
        {
            return Err("a refused MAP_FIXED unmapped what was there");
        }
        if map(private, 4 * PAGE, PROT_READ, fixed, u64::MAX) != private as i64 {
            return Err("MAP_FIXED that adds nothing failed at RLIMIT_AS");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/map_limits", smoke_abi_map_limits_rlimit_as);

/// `RLIMIT_DATA` is for private writable memory, mapped so or made so.
fn smoke_abi_map_limits_rlimit_data() -> TestResult {
    with_space(|space| {
        set_limit(RLIMIT_DATA, 4 * PAGE);
        if map_anonymous(5, PROT_RW) != ENOMEM || map_anonymous(3, PROT_RW) <= 0 {
            return Err("mmap does not hold private writable memory to RLIMIT_DATA");
        }
        let shared = MAP_SHARED | MAP_ANONYMOUS;
        if map(0, 5 * PAGE, PROT_RW, shared, u64::MAX) <= 0 {
            return Err("shared memory counted for RLIMIT_DATA");
        }
        let read_only = map_anonymous(5, PROT_READ);
        if read_only <= 0 {
            return Err("read-only memory counted for RLIMIT_DATA");
        }
        let read_only = read_only as u64;
        if protect(read_only, 2, PROT_RW) != Some(ENOMEM) {
            return Err("mprotect past RLIMIT_DATA was not ENOMEM");
        }
        if space
            .lookup(VirtAddr::new(read_only))
            .is_none_or(|region| region.perms.contains(RegionPerms::WRITE))
        {
            return Err("a refused mprotect changed the mapping");
        }
        if protect(read_only, 1, PROT_RW) != Some(0) {
            return Err("mprotect within RLIMIT_DATA failed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/map_limits", smoke_abi_map_limits_rlimit_data);

/// The pages of a private file mapping that `MAP_POPULATE` reads ahead of the
/// mapping are given back when the mapping is refused, and are the mapping's
/// when it is not.
fn smoke_abi_map_limits_refused_file_mapping_keeps_no_page() -> TestResult {
    const MAP_POPULATE: u64 = 0x8000;
    const PAGES: u64 = 64;
    const CALLS: usize = 32;
    with_space(|space| {
        let fd = call(Syscall::MemfdCreate.raw(), a1(c"file".as_ptr() as u64, 0))
            .filter(|fd| *fd >= 0)
            .ok_or("memfd_create failed")? as u64;
        let byte = [0x5Au8];
        if call(Syscall::Ftruncate.raw(), a1(fd, PAGES * PAGE)) != Some(0)
            || call(Syscall::Pwrite64.raw(), a3(fd, byte.as_ptr() as u64, 1, 0)) != Some(1)
        {
            return Err("setup: the file did not get its contents");
        }
        let around = map_anonymous(PAGES + 2, PROT_RW);
        if around <= 0 {
            return Err("the mapping to replace a part of failed");
        }
        let middle = around as u64 + PAGE;
        let replace = || {
            let flags = MAP_PRIVATE | MAP_FIXED | MAP_POPULATE;
            map(middle, PAGES * PAGE, PROT_READ, flags, fd)
        };
        narf_memory::set_max_map_count(1);
        let before = narf_memory::frame_stats().free;
        for _ in 0..CALLS {
            if replace() != ENOMEM {
                return Err("a file mapping that splits at the limit was not ENOMEM");
            }
        }
        // Others allocate too: half of what the calls read is well above that.
        let after = narf_memory::frame_stats().free;
        if before.saturating_sub(after) >= CALLS * PAGES as usize / 2 {
            return Err("a refused file mapping kept the pages it had read");
        }
        if space.regions_snapshot().len() != 1 {
            return Err("a refused file mapping changed the mappings");
        }
        narf_memory::set_max_map_count(8);
        if replace() != middle as i64 {
            return Err("a file mapping below the limit failed");
        }
        let mut back = [0u8; 1];
        if space.copy_user_bytes_nofault(VirtAddr::new(middle), &mut back) != 1 || back != byte {
            return Err("MAP_POPULATE did not map the file's bytes");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/map_limits",
    smoke_abi_map_limits_refused_file_mapping_keeps_no_page
);

/// `io_setup` maps a page, so it is held to the limits as `mmap` is.
fn smoke_abi_map_limits_io_setup() -> TestResult {
    with_space(|space| {
        for prot in [PROT_NONE, PROT_READ] {
            if map_anonymous(1, prot) <= 0 {
                return Err("setup: mmap failed");
            }
        }
        let io_setup = || {
            let mut id = 0u64;
            let result = call(Syscall::IoSetup.raw(), a1(1, &raw mut id as u64));
            (result, id)
        };
        narf_memory::set_max_map_count(1);
        if io_setup() != (Some(ENOMEM), 0) {
            return Err("io_setup above vm.max_map_count was not ENOMEM");
        }
        narf_memory::set_max_map_count(8);
        set_limit(RLIMIT_AS, 2 * PAGE);
        if io_setup() != (Some(ENOMEM), 0) {
            return Err("io_setup past RLIMIT_AS was not ENOMEM");
        }
        if space.regions_snapshot().len() != 2 {
            return Err("a refused io_setup left a mapping");
        }
        set_limit(RLIMIT_AS, 3 * PAGE);
        let (result, id) = io_setup();
        if result != Some(0) || call(Syscall::IoDestroy.raw(), a0(id)) != Some(0) {
            return Err("io_setup within the limits failed");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi/map_limits", smoke_abi_map_limits_io_setup);

/// `MAP_GROWSDOWN` makes a stack: an access below it makes it grow, within
/// `RLIMIT_AS`, and the kernel puts no mapping into the gap below it.
fn smoke_abi_mmap_growsdown_makes_a_stack() -> TestResult {
    const MAP_GROWSDOWN: u64 = 0x100;
    with_space(|space| {
        let flags = MAP_PRIVATE | MAP_ANONYMOUS;
        let start = map(0, 1024 * PAGE, PROT_NONE, flags, u64::MAX);
        if start <= 0 || unmap(start as u64, 1024) != Some(0) {
            return Err("setup: no free range");
        }
        let stack = start as u64 + 600 * PAGE;
        let grows = flags | MAP_FIXED | MAP_GROWSDOWN;
        let mapped = map(stack, 2 * PAGE, PROT_RW, grows, u64::MAX);
        if mapped != stack as i64 {
            return Err("MAP_GROWSDOWN was refused");
        }
        let below = map(0, 400 * PAGE, PROT_READ, flags, u64::MAX);
        if below <= 0 || (below as u64 + 400 * PAGE + 256 * PAGE > stack && below < mapped) {
            return Err("a mapping was put into the gap below a stack");
        }
        let used = space.total_vm() * PAGE;
        let grow = |to| {
            let limits = crate::handlers::current_stack_growth_limits();
            // SAFETY: the test's address space has a live root of its own, and the
            // allocator and the direct map are up.
            unsafe { space.try_grow_stack_limited(VirtAddr::new(to), limits) }
        };
        set_limit(RLIMIT_AS, used + 2 * PAGE);
        if grow(stack - 3 * PAGE).is_ok() || grow(stack - 2 * PAGE).is_err() {
            return Err("the stack does not grow up to RLIMIT_AS");
        }
        let region = (space.lookup(VirtAddr::new(stack))).ok_or("the stack is gone")?;
        if region.base.as_u64() != stack - 2 * PAGE || region.len != 4 * PAGE {
            return Err("the stack is not one mapping");
        }
        Ok(())
    })
}
kernel_test_in!(
    "syscall_abi/map_limits",
    smoke_abi_mmap_growsdown_makes_a_stack
);
