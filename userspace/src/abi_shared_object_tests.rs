// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! A shared mapping's pages that its object has nothing for: past the end,
//! where `mremap` made it longer, or where a device has no memory.

use alloc::sync::Arc;

use narf_filesystem::{FileOps, FsError, FsFuture, MmapBacking, Mode, Stat};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, AddressSpaceError, VirtAddr};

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
