// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A shared mapping's pages that its object has nothing for: past the end,
//! where `mremap` made it longer, or where a device has no memory.

use alloc::sync::Arc;

use narf_filesystem::{FileOps, FsError, FsFuture, MmapBacking, Mode, Stat};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, AddressSpaceError, VirtAddr, VmaAdvice};

use crate::abi_test_support::*;

const PAGE: u64 = 4096;
const MREMAP_MAYMOVE: u64 = 1;

static SHARED_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);

fn lookup_test_as() -> Option<Arc<AddressSpace>> {
    SHARED_AS.lock().clone()
}

/// Run `body` in an address space of its own.
fn with_space(body: impl FnOnce(&Arc<AddressSpace>) -> Result<(), &'static str>) -> TestResult {
    with_setup(|| {
        // SAFETY: kernel tests run with paging enabled; the new root inherits
        // only the kernel half and SHARED_AS owns it for the whole body.
        let space = unsafe { AddressSpace::new_for_user() }
            .map(Arc::new)
            .map_err(|_| "failed to create the test address space")?;
        drop(SHARED_AS.replace(Some(Arc::clone(&space))));
        crate::handlers::install_address_space_lookup(lookup_test_as);
        let result = body(&space);
        crate::handlers::restore_address_space_lookup(None);
        drop(SHARED_AS.replace(None));
        result
    })
}

fn unmap(addr: u64, pages: u64) -> Option<i64> {
    call(Syscall::Munmap.raw(), a1(addr, pages * PAGE))
}

/// Fault `va` as a user access would.
fn fault(space: &AddressSpace, va: u64) -> Result<(), AddressSpaceError> {
    // SAFETY: `space` is a live user root and paging is enabled.
    unsafe { space.demand_alloc_page(VirtAddr::new(va)) }
}

/// The frame that backs `va`, if there is one.
fn frame_at(space: &AddressSpace, va: u64) -> Option<u64> {
    let region = space.lookup(VirtAddr::new(va))?;
    let index = (va - region.base.as_u64()) / PAGE;
    let phys = region.phys.get(index as usize)?.raw();
    (phys != 0).then_some(phys)
}

/// `mremap` may make the mapping of a segment longer than the segment. Past its
/// end there is SIGBUS (`shmem_fault`) and no page.
fn smoke_abi_shared_object_grown_shm_mapping_ends_with_the_segment() -> TestResult {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    with_space(|space| {
        let id = call(Syscall::Shmget.raw(), a2(0, PAGE, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        let attached = call(Syscall::Shmat.raw(), a2(id, 0, 0));
        let verdict = (|| -> Result<(), &'static str> {
            let base = attached
                .filter(|base| *base > 0)
                .ok_or("setup: shmat failed")? as u64;
            let grown = call(
                Syscall::Mremap.raw(),
                a3(base, PAGE, 3 * PAGE, MREMAP_MAYMOVE),
            )
            .filter(|grown| *grown > 0)
            .ok_or("growing an attachment failed")? as u64;
            if fault(space, grown).is_err() || frame_at(space, grown).is_none() {
                return Err("the segment's page is not there");
            }
            for page in 1..3 {
                let va = grown + page * PAGE;
                if fault(space, va) != Err(AddressSpaceError::Bus) || frame_at(space, va).is_some()
                {
                    return Err("a page came into being past the end of a segment");
                }
            }
            if unmap(grown, 3) != Some(0) {
                return Err("munmap of a grown attachment failed");
            }
            Ok(())
        })();
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        verdict
    })
}
kernel_test_in!(
    "syscall_abi/shared_object",
    smoke_abi_shared_object_grown_shm_mapping_ends_with_the_segment
);

/// An attachment that `mremap` made longer than its segment stays attached until the last
/// part of its mapping goes, and `shmdt` takes all of it away.
fn smoke_abi_shared_object_grown_shm_mapping_is_one_attachment() -> TestResult {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    const IPC_STAT: u64 = 2;
    with_space(|space| {
        let id = call(Syscall::Shmget.raw(), a2(0, PAGE, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        // `shmid64_ds::shm_nattch`.
        let attached = || {
            let mut stat = [0u64; 14];
            let args = a2(id, IPC_STAT, stat.as_mut_ptr() as u64);
            (call(Syscall::Shmctl.raw(), args) == Some(0)).then_some(stat[11])
        };
        let attach_and_grow = || -> Result<u64, &'static str> {
            let base = call(Syscall::Shmat.raw(), a2(id, 0, 0))
                .filter(|base| *base > 0)
                .ok_or("setup: shmat failed")? as u64;
            let args = a3(base, PAGE, 3 * PAGE, MREMAP_MAYMOVE);
            call(Syscall::Mremap.raw(), args)
                .filter(|grown| *grown > 0)
                .map(|grown| grown as u64)
                .ok_or("growing an attachment failed")
        };
        let verdict = (|| -> Result<(), &'static str> {
            let grown = attach_and_grow()?;
            if unmap(grown, 1) != Some(0) || attached() != Some(1) {
                return Err("an attachment went with the first part of its mapping");
            }
            if unmap(grown + PAGE, 2) != Some(0) || attached() != Some(0) {
                return Err("an attachment outlasts its mapping");
            }
            let grown = attach_and_grow()?;
            if call(Syscall::Shmdt.raw(), a0(grown)) != Some(0) || attached() != Some(0) {
                return Err("shmdt did not detach a grown attachment");
            }
            if (0..3).any(|page| space.lookup(VirtAddr::new(grown + page * PAGE)).is_some()) {
                return Err("shmdt left a part of a grown attachment mapped");
            }
            Ok(())
        })();
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        verdict
    })
}
kernel_test_in!(
    "syscall_abi/shared_object",
    smoke_abi_shared_object_grown_shm_mapping_is_one_attachment
);

/// `shm_nattch` counts the mappings of a segment (`shm_open`, `shm_close`): three once
/// `mprotect` cut one, one less for each that goes, and none after `shmdt`.
fn smoke_abi_shared_object_nattch_counts_mappings() -> TestResult {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    const IPC_STAT: u64 = 2;
    const PROT_READ: u64 = 1;
    with_space(|_| {
        let id = call(Syscall::Shmget.raw(), a2(0, 5 * PAGE, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        // `shmid64_ds::shm_nattch`.
        let attached = || {
            let mut stat = [0u64; 14];
            let args = a2(id, IPC_STAT, stat.as_mut_ptr() as u64);
            (call(Syscall::Shmctl.raw(), args) == Some(0)).then_some(stat[11])
        };
        let verdict = (|| -> Result<(), &'static str> {
            let base = call(Syscall::Shmat.raw(), a2(id, 0, 0))
                .filter(|base| *base > 0)
                .ok_or("setup: shmat failed")? as u64;
            if attached() != Some(1) {
                return Err("a new attachment is not one mapping");
            }
            let middle = a2(base + 2 * PAGE, PAGE, PROT_READ);
            if call(Syscall::MProtect.raw(), middle) != Some(0) || attached() != Some(3) {
                return Err("the mappings that mprotect made do not count");
            }
            if unmap(base + 2 * PAGE, 1) != Some(0) || attached() != Some(2) {
                return Err("a mapping that went still counts");
            }
            if unmap(base + 4 * PAGE, 1) != Some(0) || attached() != Some(2) {
                return Err("a mapping that became shorter does not count once");
            }
            if call(Syscall::Shmdt.raw(), a0(base)) != Some(0) || attached() != Some(0) {
                return Err("shmdt left something attached");
            }
            Ok(())
        })();
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        verdict
    })
}
kernel_test_in!(
    "syscall_abi/shared_object",
    smoke_abi_shared_object_nattch_counts_mappings
);

/// What `shmctl` tells of a segment since the last look: `shm_nattch`, and whether a mapping of
/// it was opened (`shm_atime`) or closed (`shm_dtime`). `shm_lpid` is told with either.
fn segment_told(id: u64) -> Option<(u64, bool, bool)> {
    const IPC_STAT: u64 = 2;
    // `shmid64_ds`.
    let mut stat = [0u64; 14];
    let args = a2(id, IPC_STAT, stat.as_mut_ptr() as u64);
    if call(Syscall::Shmctl.raw(), args) != Some(0) {
        return None;
    }
    crate::handlers::__test_shm_forget_last(id);
    let (opened, closed) = (stat[7] != u64::MAX, stat[8] != u64::MAX);
    let has_pid = stat[10] >> 32 != 0;
    (opened || closed || !has_pid).then_some((stat[11], opened, closed))
}

/// `mbind` with `MPOL_LOCAL`.
fn bind_local(addr: u64, pages: u64) -> Option<i64> {
    const MPOL_LOCAL: u64 = 4;
    call(Syscall::Mbind.raw(), a2(addr, pages * PAGE, MPOL_LOCAL))
}

/// `vma_modify`: a call that changes a part of an attachment makes mappings, and each new one
/// is an attach of the caller (`shm_open`). A part that is like its neighbour then goes to it,
/// and no mapping ends by being like the ones beside it.
fn smoke_abi_shared_object_cuts_of_a_segment_are_told() -> TestResult {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    const PROT_READ: u64 = 1;
    const PROT_RW: u64 = 3;
    const MADV_DONTDUMP: u64 = 16;
    with_space(|_| {
        let id = call(Syscall::Shmget.raw(), a2(0, 6 * PAGE, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        let verdict = (|| -> Result<(), &'static str> {
            let base = call(Syscall::Shmat.raw(), a2(id, 0, 0))
                .filter(|base| *base > 0)
                .ok_or("setup: shmat failed")? as u64;
            if segment_told(id).map(|told| told.0) != Some(1) {
                return Err("a new attachment is not one mapping");
            }
            let protect = |page: u64, pages: u64, prot| {
                call(
                    Syscall::MProtect.raw(),
                    a2(base + page * PAGE, pages * PAGE, prot),
                )
            };
            if protect(2, 1, PROT_READ) != Some(0) || segment_told(id) != Some((3, true, false)) {
                return Err("mprotect did not attach the mappings that it made");
            }
            if protect(3, 1, PROT_READ) != Some(0) || segment_told(id) != Some((3, false, false)) {
                return Err("a part did not go to the mapping before it");
            }
            if protect(1, 1, PROT_READ) != Some(0) || segment_told(id) != Some((3, false, false)) {
                return Err("a part did not go to the mapping after it");
            }
            // Pages 0, 1 to 3, and 4 to 5.
            if protect(1, 3, PROT_RW) != Some(0) || segment_told(id) != Some((3, false, false)) {
                return Err("mappings that became alike do not count each");
            }
            let advice = a2(base + 4 * PAGE, PAGE, MADV_DONTDUMP);
            if call(Syscall::Madvise.raw(), advice) != Some(0)
                || segment_told(id) != Some((4, true, false))
            {
                return Err("madvise did not attach the mapping that it made");
            }
            if bind_local(base + 2 * PAGE, 1) != Some(0)
                || segment_told(id) != Some((6, true, false))
            {
                return Err("mbind did not attach the mappings that it made");
            }
            if bind_local(base + 2 * PAGE, 1) != Some(0)
                || segment_told(id) != Some((6, false, false))
            {
                return Err("mbind with the policy that is there changed something");
            }
            if unmap(base, 1) != Some(0) || segment_told(id) != Some((5, false, true)) {
                return Err("a mapping that went did not detach");
            }
            Ok(())
        })();
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        verdict
    })
}
kernel_test_in!(
    "syscall_abi/shared_object",
    smoke_abi_shared_object_cuts_of_a_segment_are_told
);

/// `munmap` of a part cuts the mapping first (`vms_gather_munmap_vmas`), which is an attach. A
/// part that `mremap` brings back is one mapping with what stayed, if that is before it
/// (`vma_merge_new_range`). It moves each of several mappings, and lengthens only one.
fn smoke_abi_shared_object_moves_of_a_segment_are_told() -> TestResult {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    const EFAULT: i64 = -14;
    with_space(|_| {
        let id = call(Syscall::Shmget.raw(), a2(0, 4 * PAGE, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        let move_pages = |from: u64, to: u64, pages: u64| {
            let args = SyscallArgs {
                arg0: from,
                arg1: pages * PAGE,
                arg2: pages * PAGE,
                arg3: 3,
                arg4: to,
                ..Default::default()
            };
            (call(Syscall::Mremap.raw(), args) == Some(to as i64))
                .then_some(())
                .ok_or("moving pages of an attachment failed")
        };
        let verdict = (|| -> Result<(), &'static str> {
            let attach = || {
                call(Syscall::Shmat.raw(), a2(id, 0, 0))
                    .filter(|base| *base > 0)
                    .map(|base| base as u64)
                    .ok_or("setup: shmat failed")
            };
            let base = attach()?;
            let _ = segment_told(id);
            if unmap(base + 3 * PAGE, 1) != Some(0) || segment_told(id) != Some((1, true, true)) {
                return Err("munmap of the end of a mapping did not cut it first");
            }
            let away = base + 64 * PAGE;
            move_pages(base + PAGE, away, 1)?;
            if segment_told(id) != Some((3, true, true)) {
                return Err("a part that moved is not a mapping of its own");
            }
            move_pages(away, base + PAGE, 1)?;
            if segment_told(id) != Some((2, false, true)) {
                return Err("a part that came back is not one with what stayed before it");
            }
            move_pages(base, away, 1)?;
            move_pages(away, base, 1)?;
            // Pages 0 to 1, and 2.
            if segment_told(id) != Some((2, true, true)) {
                return Err("a part that came back is not one with what stayed after it");
            }
            if call(Syscall::Shmdt.raw(), a0(base)) != Some(0)
                || segment_told(id) != Some((0, false, true))
            {
                return Err("shmdt left something attached");
            }

            let base = attach()?;
            if bind_local(base, 1) != Some(0) || segment_told(id) != Some((2, true, false)) {
                return Err("mbind did not attach the mapping that it made");
            }
            let longer = a3(base, 4 * PAGE, 5 * PAGE, MREMAP_MAYMOVE);
            if call(Syscall::Mremap.raw(), longer) != Some(EFAULT) {
                return Err("mremap made two mappings longer");
            }
            move_pages(base, base + 64 * PAGE, 4)?;
            if segment_told(id) != Some((2, true, true)) {
                return Err("two mappings are not two after they moved");
            }
            Ok(())
        })();
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        verdict
    })
}
kernel_test_in!(
    "syscall_abi/shared_object",
    smoke_abi_shared_object_moves_of_a_segment_are_told
);

/// A fork while a call changes a part of an attachment gives the child the mappings that there
/// are then, and `shm_nattch` counts them for both, until the child goes.
fn smoke_abi_shared_object_fork_during_a_change_counts_mappings() -> TestResult {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    with_space(|space| {
        let id = call(Syscall::Shmget.raw(), a2(0, 3 * PAGE, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        let mappings = || segment_told(id).map(|told| told.0);
        let verdict = (|| -> Result<(), &'static str> {
            let base = call(Syscall::Shmat.raw(), a2(id, 0, 0))
                .filter(|base| *base > 0)
                .ok_or("setup: shmat failed")? as u64;
            if mappings() != Some(1) {
                return Err("a new attachment is not one mapping");
            }
            let (from, to) = (base + PAGE, base + 2 * PAGE);
            let change = || -> Result<AddressSpace, &'static str> {
                space
                    .with_vma_transaction(|| {
                        // SAFETY: the VMA transaction is held.
                        unsafe { space.advise_vmas_locked(from, to, VmaAdvice::DontDump) }
                    })
                    .map_err(|_| "setup: the change failed")?;
                // SAFETY: the parent has a live root, and the test owns the child.
                unsafe { space.clone_for_fork() }.map_err(|_| "fork failed")
            };
            let child = crate::handlers::with_shm_modify(space, from, to, change)?;
            if mappings() != Some(6) {
                return Err("the mappings of parent and child do not count each");
            }
            drop(child);
            if mappings() != Some(3) {
                return Err("the mappings of the child did not go with it");
            }
            if call(Syscall::Shmdt.raw(), a0(base)) != Some(0) || mappings() != Some(0) {
                return Err("shmdt left something attached");
            }
            Ok(())
        })();
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        verdict
    })
}
kernel_test_in!(
    "syscall_abi/shared_object",
    smoke_abi_shared_object_fork_during_a_change_counts_mappings
);

/// `ksys_shmdt` goes by the mappings: the one at the address, whatever its length, and then
/// those that end no later than the segment does. What `mremap` added past the end of the
/// segment stays if `mprotect` made mappings of its own of it, each for another `shmdt`.
fn smoke_abi_shared_object_shmdt_of_a_cut_attachment() -> TestResult {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    const PROT_READ: u64 = 1;
    with_space(|space| {
        let id = call(Syscall::Shmget.raw(), a2(0, 2 * PAGE, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        let verdict = (|| -> Result<(), &'static str> {
            let base = call(Syscall::Shmat.raw(), a2(id, 0, 0))
                .filter(|base| *base > 0)
                .ok_or("setup: shmat failed")? as u64;
            let args = a3(base, 2 * PAGE, 5 * PAGE, MREMAP_MAYMOVE);
            let grown = call(Syscall::Mremap.raw(), args)
                .filter(|grown| *grown > 0)
                .ok_or("growing an attachment failed")? as u64;
            for page in [1, 3] {
                let args = a2(grown + page * PAGE, PAGE, PROT_READ);
                if call(Syscall::MProtect.raw(), args) != Some(0) {
                    return Err("setup: mprotect failed");
                }
            }
            let detach = || call(Syscall::Shmdt.raw(), a0(grown));
            let there = || {
                [0, 1, 2, 3, 4].map(|page| {
                    let va = VirtAddr::new(grown + page * PAGE);
                    space.lookup(va).is_some()
                })
            };
            for left in [
                [false, false, true, true, true],
                [false, false, false, true, true],
                [false, false, false, false, true],
                [false; 5],
            ] {
                if detach() != Some(0) || there() != left {
                    return Err("shmdt took other mappings than those within the segment");
                }
            }
            if detach() != Some(-22) {
                return Err("shmdt found an attachment that is gone");
            }
            Ok(())
        })();
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        verdict
    })
}
kernel_test_in!(
    "syscall_abi/shared_object",
    smoke_abi_shared_object_shmdt_of_a_cut_attachment
);

/// `ksys_shmdt` knows a mapping by where the segment would begin with it. So a part that
/// `mremap` moved goes by that address, and one that came back to its place goes with the
/// rest, but not one that another `shmat` made.
fn smoke_abi_shared_object_shmdt_of_moved_parts() -> TestResult {
    const IPC_CREAT: u64 = 0o1000;
    const IPC_RMID: u64 = 0;
    const MAYMOVE_FIXED: u64 = 3;
    with_space(|space| {
        let id = call(Syscall::Shmget.raw(), a2(0, 2 * PAGE, IPC_CREAT | 0o600))
            .filter(|id| *id > 0)
            .ok_or("setup: shmget failed")? as u64;
        let attach = || {
            call(Syscall::Shmat.raw(), a2(id, 0, 0))
                .filter(|base| *base > 0)
                .map(|base| base as u64)
                .ok_or("setup: shmat failed")
        };
        let detach = |addr| call(Syscall::Shmdt.raw(), a0(addr));
        let is_there = |va| space.lookup(VirtAddr::new(va)).is_some();
        let move_page = |from, to| {
            let args = SyscallArgs {
                arg0: from,
                arg1: PAGE,
                arg2: PAGE,
                arg3: MAYMOVE_FIXED,
                arg4: to,
                ..Default::default()
            };
            (call(Syscall::Mremap.raw(), args) == Some(to as i64))
                .then_some(())
                .ok_or("moving a page of an attachment failed")
        };
        let verdict = (|| -> Result<(), &'static str> {
            let base = attach()?;
            let away = base + 64 * PAGE;
            move_page(base + PAGE, away)?;
            if detach(away) != Some(-22) || detach(away - PAGE) != Some(0) || is_there(away) {
                return Err("a moved part does not go by the address of the segment");
            }
            if !is_there(base) || detach(base) != Some(0) || is_there(base) {
                return Err("the part that stayed did not go by itself");
            }

            let base = attach()?;
            let away = base + 64 * PAGE;
            move_page(base + PAGE, away)?;
            move_page(away, base + PAGE)?;
            if detach(base) != Some(0) || is_there(base) || is_there(base + PAGE) {
                return Err("a part that came back did not go with the rest");
            }

            let (base, other) = (attach()?, attach()?);
            move_page(other + PAGE, base + PAGE)?;
            if detach(base) != Some(0) || is_there(base) || !is_there(base + PAGE) {
                return Err("shmdt took a part of another attachment");
            }
            if detach(base) != Some(0) || is_there(base + PAGE) || detach(other) != Some(0) {
                return Err("the parts of the other attachment did not go");
            }
            Ok(())
        })();
        let _ = call(Syscall::Shmctl.raw(), a2(id, IPC_RMID, 0));
        verdict
    })
}
kernel_test_in!(
    "syscall_abi/shared_object",
    smoke_abi_shared_object_shmdt_of_moved_parts
);

/// A device with one page of memory for two of its file.
struct HalfDevice(u64);
impl FileOps for HalfDevice {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Ok(0) })
    }
    fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async move { Ok(buf.len()) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }
    fn mmap_backing(&self, _offset: u64, _len: usize) -> Result<MmapBacking, FsError> {
        Ok(MmapBacking {
            frames: alloc::vec![self.0, 0],
            lifetime: None,
            memory_type: narf_memory::MemoryType::WriteBack,
        })
    }
}

/// `mmap` of a device takes a page the device has nothing for: an access there
/// is SIGBUS and no page, as `vm_fault_cpu` answers for a purged buffer.
fn smoke_abi_shared_object_device_page_without_memory_is_bus() -> TestResult {
    let Ok(frame) = narf_memory::alloc_frame() else {
        return TestResult::Skip("device frame allocation failed");
    };
    let phys = frame.start_address().raw();
    let result = with_space(|space| {
        let fd = crate::fd::install(
            FAKE_TASK,
            crate::fd::FdEntry {
                ops: narf_lib::tcb_arena::TcbArc::new(HalfDevice(phys)),
                offset: 0,
                flags: 0,
                status_flags: 2,
            },
        )
        .ok_or("fd install failed")? as u64;
        let verdict = (|| -> Result<(), &'static str> {
            let base = call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: 2 * PAGE,
                    arg2: 3,
                    arg3: 1,
                    arg4: fd,
                    arg5: 0,
                },
            )
            .filter(|base| *base > 0)
            .ok_or("the device was not mapped")? as u64;
            let ends = if fault(space, base).is_err() || frame_at(space, base) != Some(phys) {
                Err("the device's page is not there")
            } else if fault(space, base + PAGE) != Err(AddressSpaceError::Bus)
                || frame_at(space, base + PAGE).is_some()
            {
                Err("a page came into being that the device does not have")
            } else {
                Ok(())
            };
            if unmap(base, 2) != Some(0) {
                return Err("munmap of the device failed");
            }
            ends
        })();
        let _ = call(Syscall::Close.raw(), a0(fd));
        verdict
    });
    narf_memory::free_frame(frame);
    result
}
kernel_test_in!(
    "syscall_abi/shared_object",
    smoke_abi_shared_object_device_page_without_memory_is_bus
);
