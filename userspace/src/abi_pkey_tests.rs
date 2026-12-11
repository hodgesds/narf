// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `pkey_alloc`, `pkey_free` and `pkey_mprotect` (mm/mprotect.c,
//! arch/x86/mm/pkeys.c), and the key of an execute-only mapping.
//!
//! What a key does to a load, a store and a system call needs a program:
//! `pkey_smoke`.

use narf_kernel_test::{kernel_test_in, TestResult};
use narf_memory::{pkeys, AddressSpace, VirtAddr};

use crate::abi_test_support::*;
use crate::syscall::{Syscall, SyscallArgs};

const EINVAL: i64 = -22;
const ENOSPC: i64 = -28;
const ENOMEM: i64 = -12;
const PAGE: u64 = 4096;
const READ: u64 = 1;
const READ_WRITE: u64 = 3;
const EXEC: u64 = 4;
const NO_KEY: u64 = -1i32 as u32 as u64;

fn alloc(rights: u64) -> Option<i64> {
    call(Syscall::PkeyAlloc.raw(), a1(0, rights))
}

fn free(key: u64) -> Option<i64> {
    call(Syscall::PkeyFree.raw(), a0(key))
}

fn protect(base: u64, pages: u64, prot: u64, key: u64) -> Option<i64> {
    call(
        Syscall::PkeyMprotect.raw(),
        a3(base, pages * PAGE, prot, key),
    )
}

fn map(pages: u64, prot: u64) -> Result<u64, &'static str> {
    let args = SyscallArgs {
        arg0: 0,
        arg1: pages * PAGE,
        arg2: prot,
        arg3: 0x22, // MAP_PRIVATE | MAP_ANONYMOUS
        arg4: u64::MAX,
        arg5: 0,
    };
    match call(Syscall::Mmap.raw(), args) {
        Some(base) if base > 0 => Ok(base as u64),
        _ => Err("mmap failed"),
    }
}

fn space() -> Result<alloc::sync::Arc<AddressSpace>, &'static str> {
    crate::handlers::current_address_space().ok_or("no address space")
}

fn key_at(addr: u64) -> Result<u8, &'static str> {
    let space = space()?;
    let region = space.lookup(VirtAddr::new(addr)).ok_or("no mapping")?;
    Ok(region.perms.pkey())
}

/// A program with its own address space, and with the PKRU of a new one. The
/// test's CPU gets its own back.
fn with_program(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    #[cfg(target_arch = "x86_64")]
    use narf_arch::x86_64::pku;
    with_setup(|| {
        install_test_address_space()?;
        #[cfg(target_arch = "x86_64")]
        let before = pku::enabled().then(|| {
            // SAFETY: CR4.PKE is set. The test touches user memory only by
            // the kernel's own mappings.
            unsafe {
                let before = pku::read();
                pku::write(pku::INIT);
                before
            }
        });
        let result = body();
        #[cfg(target_arch = "x86_64")]
        if let Some(before) = before {
            // SAFETY: as above.
            unsafe { pku::write(before) };
        }
        result
    })
}

/// [`with_program`], where the CPU has keys.
fn with_keys(body: impl FnOnce() -> Result<(), &'static str>) -> TestResult {
    if pkeys::max_keys() == 1 {
        return TestResult::Skip("the CPU has no protection keys");
    }
    with_program(body)
}

/// Whether the calling thread may load and store through `key`.
#[cfg(target_arch = "x86_64")]
fn allowed(key: i64) -> (bool, bool) {
    use narf_arch::x86_64::pku;
    // SAFETY: only used under `with_keys`.
    let pkru = unsafe { pku::read() };
    let allows = |write| pku::allows(pkru, key as u8, write);
    (allows(false), allows(true))
}

#[cfg(not(target_arch = "x86_64"))]
fn allowed(_key: i64) -> (bool, bool) {
    (true, true)
}

fn smoke_abi_pkey_arguments() -> TestResult {
    with_program(|| {
        if call(Syscall::PkeyAlloc.raw(), a1(1, 0)) != Some(EINVAL) {
            return Err("pkey_alloc took a flag");
        }
        if alloc(4) != Some(EINVAL) {
            return Err("pkey_alloc took unknown rights");
        }
        for key in [5, 16, 99, NO_KEY] {
            if free(key) != Some(EINVAL) {
                return Err("pkey_free of a key that is not allocated");
            }
        }
        let base = map(1, READ)?;
        for key in [5, 16, 99, -2i32 as u32 as u64] {
            if protect(base, 1, READ, key) != Some(EINVAL) {
                return Err("pkey_mprotect took a key that is not allocated");
            }
        }
        // do_mprotect_pkey looks at the range before it looks at the key.
        if protect(base, 0, READ, 5) != Some(0) {
            return Err("pkey_mprotect of nothing looked at the key");
        }
        if protect(base + 1, 1, READ, 0) != Some(EINVAL) {
            return Err("pkey_mprotect took an unaligned address");
        }
        if protect(base, 1, 0x40, 0) != Some(EINVAL) {
            return Err("pkey_mprotect took an unknown protection");
        }
        if protect(base + PAGE * 64, 1, READ, 0) != Some(ENOMEM) {
            return Err("pkey_mprotect of a hole");
        }
        if protect(base, 1, READ, 0) != Some(0) || protect(base, 1, READ, NO_KEY) != Some(0) {
            return Err("pkey_mprotect with key 0 and without one");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pkey_arguments);

/// The lowest free key is next. There are 15 besides key 0, and none on a CPU
/// without them.
fn smoke_abi_pkey_alloc_and_free() -> TestResult {
    with_program(|| {
        if pkeys::max_keys() == 1 {
            return match alloc(0) {
                Some(ENOSPC) => Ok(()),
                _ => Err("pkey_alloc without hardware support is not ENOSPC"),
            };
        }
        for key in 1..16 {
            if alloc(0) != Some(key) {
                return Err("pkey_alloc does not give the lowest free key");
            }
        }
        if alloc(0) != Some(ENOSPC) {
            return Err("a sixteenth key");
        }
        if free(6) != Some(0) || free(3) != Some(0) || free(3) != Some(EINVAL) {
            return Err("pkey_free");
        }
        if alloc(0) != Some(3) || alloc(0) != Some(6) {
            return Err("freed keys are not the next ones");
        }
        // Key 0 is allocated when the address space is made, and is the
        // program's like any other.
        if free(0) != Some(0) || free(0) != Some(EINVAL) || alloc(0) != Some(0) {
            return Err("key 0");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pkey_alloc_and_free);

fn smoke_abi_pkey_alloc_sets_rights() -> TestResult {
    with_keys(|| {
        for (rights, expected) in [
            (0, (true, true)),
            (1, (false, false)),
            (2, (true, false)),
            (3, (false, false)),
        ] {
            let key = alloc(rights).filter(|key| *key > 0).ok_or("pkey_alloc")?;
            if allowed(key) != expected {
                return Err("pkey_alloc gave other rights");
            }
        }
        if allowed(1) != (true, true) {
            return Err("the rights of a later key changed the first's");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pkey_alloc_sets_rights);

/// The key goes to just the pages of the range, and stays when only their
/// protection changes or the key is freed.
fn smoke_abi_pkey_mprotect_tags_the_range() -> TestResult {
    with_keys(|| {
        let key = alloc(0).filter(|key| *key > 0).ok_or("pkey_alloc")? as u64;
        let base = map(3, READ_WRITE)?;
        // The middle page is there when it gets the key.
        let space = space()?;
        // SAFETY: the harness runs with the identity map and the allocator up.
        unsafe { space.demand_alloc_page(VirtAddr::new(base + PAGE)) }
            .map_err(|_| "could not back a page")?;
        if protect(base + PAGE, 1, READ_WRITE, key) != Some(0) {
            return Err("pkey_mprotect failed");
        }
        let keys = || -> Result<[u8; 3], &'static str> {
            Ok([
                key_at(base)?,
                key_at(base + PAGE)?,
                key_at(base + 2 * PAGE)?,
            ])
        };
        if keys()? != [0, key as u8, 0] {
            return Err("pkey_mprotect tagged other pages");
        }
        #[cfg(target_arch = "x86_64")]
        {
            // SAFETY: the test owns this live root.
            let leaf = unsafe {
                narf_memory::x86_64::paging::leaf_flags_at(space.root, VirtAddr::new(base + PAGE))
            };
            if leaf.map(|(flags, _)| flags.pk_of()) != Some(key as u8) {
                return Err("the page's entry does not have the key");
            }
        }
        if call(Syscall::MProtect.raw(), a2(base, 3 * PAGE, READ)) != Some(0)
            || protect(base, 3, READ_WRITE, NO_KEY) != Some(0)
        {
            return Err("mprotect over both failed");
        }
        if keys()? != [0, key as u8, 0] {
            return Err("mprotect did not keep the keys");
        }
        if free(key) != Some(0) || key_at(base + PAGE)? != key as u8 {
            return Err("pkey_free took the key from the page");
        }
        if protect(base, 3, READ, 0) != Some(0) || keys()? != [0; 3] {
            return Err("key 0 does not remove a key");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pkey_mprotect_tags_the_range);

/// `__execute_only_pkey` and `__arch_override_mprotect_pkey`.
fn smoke_abi_pkey_execute_only() -> TestResult {
    with_keys(|| {
        let mprotect = |base, prot| call(Syscall::MProtect.raw(), a2(base, PAGE, prot)) == Some(0);
        let mapped = map(1, EXEC)?;
        let key = key_at(mapped)?;
        if key == 0 {
            return Err("an execute-only mapping has no key");
        }
        if allowed(i64::from(key)) != (false, false) {
            return Err("an execute-only mapping can be read");
        }
        if free(u64::from(key)) != Some(EINVAL)
            || protect(mapped, 1, READ, u64::from(key)) != Some(EINVAL)
        {
            return Err("a program may name the execute-only key");
        }
        let base = map(1, READ)?;
        if !mprotect(base, EXEC) || key_at(base)? != key {
            return Err("mprotect to execute-only took another key");
        }
        if !mprotect(base, READ) || key_at(base)? != 0 {
            return Err("a mapping kept the execute-only key");
        }
        // A key that the program chose stays its own.
        let own = alloc(0).filter(|own| *own > 0).ok_or("pkey_alloc")?;
        if own == i64::from(key) {
            return Err("pkey_alloc gave out the execute-only key");
        }
        if protect(base, 1, EXEC, own as u64) != Some(0) || key_at(base)? != own as u8 {
            return Err("pkey_mprotect to execute-only lost its key");
        }
        if !mprotect(base, READ) || key_at(base)? != own as u8 {
            return Err("mprotect from execute-only lost the program's key");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pkey_execute_only);

/// `arch_dup_pkeys`, and the key that fork copies with each mapping. Both
/// address spaces go their own ways afterwards.
fn smoke_abi_pkey_fork_copies_keys() -> TestResult {
    with_keys(|| {
        let key = alloc(0).filter(|key| *key > 0).ok_or("pkey_alloc")?;
        let base = map(1, READ_WRITE)?;
        if protect(base, 1, READ_WRITE, key as u64) != Some(0) {
            return Err("pkey_mprotect failed");
        }
        let parent = space()?;
        // SAFETY: the fixture owns the parent's live root, and nothing runs in
        // either address space.
        let child = unsafe { parent.clone_for_fork() }.map_err(|_| "fork failed")?;
        let copied = child.lookup(VirtAddr::new(base)).ok_or("no mapping")?;
        if copied.perms.pkey() != key as u8 {
            return Err("the child's mapping has no key");
        }
        if !child.protection_keys().is_allocated(key as i32) {
            return Err("the child may not use its parent's key");
        }
        if free(key as u64) != Some(0) || !child.protection_keys().is_allocated(key as i32) {
            return Err("the parent freed the child's key");
        }
        Ok(())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_pkey_fork_copies_keys);

/// Before the fault handler maps a page for an access, it asks whether the key
/// of the mapping allows it.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_pkey_fault_finds_refusing_key() -> TestResult {
    use narf_arch::x86_64::pku;
    with_keys(|| {
        let base = map(2, READ_WRITE)?;
        let space = space()?;
        let refusing = |addr, write, pkru| space.refusing_key(VirtAddr::new(addr), write, pkru);
        if refusing(base, true, !0).is_some() {
            return Err("a key refused access where none was allocated");
        }
        let key = alloc(0).filter(|key| *key > 0).ok_or("pkey_alloc")? as u8;
        if protect(base, 1, READ_WRITE, u64::from(key)) != Some(0) {
            return Err("pkey_mprotect failed");
        }
        let open = pku::with_rights(pku::INIT, key, 0);
        let reads = pku::with_rights(pku::INIT, key, pku::DISABLE_WRITE);
        for (write, pkru, expected) in [
            (false, pku::INIT, Some(key)),
            (true, pku::INIT, Some(key)),
            (false, reads, None),
            (true, reads, Some(key)),
            (true, open, None),
        ] {
            if refusing(base + 5, write, pkru) != expected {
                return Err("the key of the mapping was not applied");
            }
        }
        if refusing(base + PAGE, true, pku::INIT).is_some() {
            return Err("the key applied to its neighbour");
        }
        if free(u64::from(key)) != Some(0) || refusing(base, true, pku::INIT) != Some(key) {
            return Err("a freed key no longer protects its pages");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_pkey_fault_finds_refusing_key);

/// `mlock` and `MADV_POPULATE_*` ask for the key themselves (`check_vma_flags`),
/// for no fault does when the kernel populates a mapping. What Linux returned is
/// from running these cases there; `pkey_smoke` has them too.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_pkey_populate_asks_for_the_key() -> TestResult {
    use narf_arch::x86_64::pku;

    const POPULATE_READ: u64 = 22;
    const POPULATE_WRITE: u64 = 23;
    const NO_ACCESS: u64 = 1;
    const NO_WRITE: u64 = 2;
    let mlock = |base| call(Syscall::MLock.raw(), a1(base, 3 * PAGE));
    let populate = |base, how| call(Syscall::Madvise.raw(), a2(base, 3 * PAGE, how));
    let resident = |base: u64| -> Result<usize, &'static str> {
        let space = space()?;
        let there = |page: &u64| {
            let at = VirtAddr::new(base + page * PAGE);
            space
                .page_backing(at)
                .is_some_and(|(_, phys)| phys.raw() != 0)
        };
        Ok((0..3).filter(there).count())
    };
    with_keys(|| {
        let key = alloc(0).filter(|key| *key > 0).ok_or("pkey_alloc")? as u64;
        // Three pages, of which `pages` have the key, for a thread with `rights`.
        let keyed = |pages: core::ops::Range<u64>, prot, rights: u64| {
            let base = map(3, prot)?;
            let (at, count) = (base + pages.start * PAGE, pages.end - pages.start);
            if protect(at, count, prot, key) != Some(0) {
                return Err("pkey_mprotect failed");
            }
            // SAFETY: as in `with_program`, which undoes it.
            unsafe { pku::write(pku::with_rights(pku::INIT, key as u8, rights as u32)) };
            Ok(base)
        };
        let base = keyed(1..2, READ_WRITE, NO_ACCESS)?;
        if mlock(base) != Some(ENOMEM) || resident(base)? != 1 {
            return Err("mlock did not stop at the page with the closed key");
        }
        let base = keyed(1..2, READ_WRITE, NO_ACCESS)?;
        if populate(base, POPULATE_READ) != Some(EINVAL) || resident(base)? != 1 {
            return Err("MADV_POPULATE_READ did not stop at the page with the closed key");
        }
        let base = map(3, READ_WRITE)?;
        if populate(base, POPULATE_WRITE) != Some(0)
            || protect(base, 3, READ_WRITE, key) != Some(0)
            || mlock(base) != Some(ENOMEM)
            || resident(base)? != 3
        {
            return Err("mlock did not ask for the key of pages that are there");
        }
        // Private writable mappings are populated by stores, others by loads.
        let base = keyed(0..3, READ_WRITE, NO_WRITE)?;
        if mlock(base) != Some(ENOMEM) || resident(base)? != 0 {
            return Err("mlock stored through a key that allows loads only");
        }
        if populate(base, POPULATE_WRITE) != Some(EINVAL) || resident(base)? != 0 {
            return Err("MADV_POPULATE_WRITE stored through a key that allows loads only");
        }
        if populate(base, POPULATE_READ) != Some(0) || resident(base)? != 3 {
            return Err("MADV_POPULATE_READ needs more than loads");
        }
        let base = keyed(0..3, READ, NO_WRITE)?;
        if mlock(base) != Some(0) || resident(base)? != 3 {
            return Err("mlock of a read-only mapping needs more than loads");
        }
        let base = map(3, EXEC)?;
        if mlock(base) != Some(ENOMEM) || resident(base)? != 0 {
            return Err("mlock populated an execute-only mapping");
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_pkey_populate_asks_for_the_key);

/// A thread pins its own memory only as its keys permit (`check_vma_flags`),
/// also pages that are there. With `FOLL_REMOTE` they do not count.
#[cfg(target_arch = "x86_64")]
fn smoke_abi_pkey_pins_ask_for_the_key() -> TestResult {
    use narf_arch::x86_64::pku;
    use narf_memory::PageAccess::{Read, Write};

    const NO_ACCESS: u32 = 1;
    const NO_WRITE: u32 = 2;
    with_keys(|| {
        let key = alloc(0).filter(|key| *key > 0).ok_or("pkey_alloc")? as u64;
        let space = space()?;
        let base = map(2, READ_WRITE)?;
        if protect(base, 2, READ_WRITE, key) != Some(0) {
            return Err("pkey_mprotect failed");
        }
        // The first page is there, the second is not.
        // SAFETY: the harness runs with the identity map and the allocator up.
        unsafe { space.demand_alloc_page(VirtAddr::new(base)) }.map_err(|_| "fault")?;
        for (rights, read, write) in [
            (NO_ACCESS, false, false),
            (NO_WRITE, true, false),
            (0, true, true),
        ] {
            // SAFETY: as in `with_program`, which undoes it.
            unsafe { pku::write(pku::with_rights(pku::INIT, key as u8, rights)) };
            for page in [base, base + PAGE] {
                let at = VirtAddr::new(page);
                for (access, allowed) in [(Read, read), (Write, write)] {
                    if space.pin_user_page(at, access).is_some() != allowed {
                        return Err("the key of the page did not decide about the pin");
                    }
                    if space.pin_user_page_remote(at, access).is_none() {
                        return Err("the key of the page applied to a remote pin");
                    }
                }
            }
        }
        Ok(())
    })
}
#[cfg(target_arch = "x86_64")]
kernel_test_in!("syscall_abi", smoke_abi_pkey_pins_ask_for_the_key);

/// `force_sig_pkuerr`: si_addr, and si_pkey after its padding.
fn smoke_abi_pkey_fault_siginfo() -> TestResult {
    let info = crate::handlers::ptrace_fault_siginfo(11, 4, 0x1234_5000, 9);
    let word = |at: usize| u32::from_ne_bytes(info[at..at + 4].try_into().unwrap());
    if (word(8), word(16), word(20)) != (4, 0x1234_5000, 0) {
        return TestResult::Fail("si_code or si_addr");
    }
    if word(32) != 9 || word(24) != 0 {
        return TestResult::Fail("si_pkey is not where programs read it");
    }
    // A SEGV_ACCERR has none.
    let info = crate::handlers::ptrace_fault_siginfo(11, 2, 0x1234_5000, 9);
    if info[24..].iter().any(|byte| *byte != 0) {
        return TestResult::Fail("another fault has a key");
    }
    TestResult::Pass
}
kernel_test_in!("syscall_abi", smoke_abi_pkey_fault_siginfo);

/// `mmap(PROT_NONE)`: nothing can read the mapping until `mprotect` allows it.
fn smoke_abi_mmap_prot_none_has_no_access() -> TestResult {
    with_program(|| {
        let base = map(1, 0)?;
        let space = space()?;
        let perms = || {
            space
                .lookup(VirtAddr::new(base))
                .map(|region| region.perms.prot_only())
        };
        if perms() != Some(narf_memory::RegionPerms(0)) {
            return Err("a PROT_NONE mapping has permissions");
        }
        // SAFETY: the harness runs with the identity map and the allocator up.
        if unsafe { space.demand_alloc_page(VirtAddr::new(base)) }.is_ok() {
            return Err("a fault backed a page of a PROT_NONE mapping");
        }
        if call(Syscall::MProtect.raw(), a2(base, PAGE, READ_WRITE)) != Some(0) {
            return Err("mprotect of a PROT_NONE mapping failed");
        }
        // SAFETY: as above.
        unsafe { space.demand_alloc_page(VirtAddr::new(base)) }
            .map_err(|_| "a fault failed after mprotect")
            .map(|_| ())
    })
}
kernel_test_in!("syscall_abi", smoke_abi_mmap_prot_none_has_no_access);
