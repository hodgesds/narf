// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Revocable device mappings through the real `mmap(2)` path.
//!
//! `sys_mmap` must install the VM relocation hook before asking the device
//! for backing, and call `FileOps::mmap_published` exactly once, only after
//! the leaves exist. The hook (`mapped_file::relocate_device_frames`) then
//! revokes the published aliases, preserves a driver commit error, refuses a
//! census shortfall as `Busy`, and on success rebinds present leaves while a
//! PROT_NONE page stays absent. `munmap` releases the device's lifetime token.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use narf_filesystem::{FileOps, FsError, FsFuture, MmapBacking, MmapLifetime, Mode, Stat};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{AddressSpace, PhysAddr, VirtAddr};

use crate::abi_test_support::*;

const PROT_NONE: u64 = 0;
const PROT_READ: u64 = 1;
const PROT_WRITE: u64 = 2;
const MAP_SHARED: u64 = 1;
const O_RDWR: u32 = 2;
const PAGE: u64 = 4096;

static DEVICE_AS: IrqSafeSpinLock<Option<Arc<AddressSpace>>> = IrqSafeSpinLock::new(None);
static FRAMES: IrqSafeSpinLock<Vec<u64>> = IrqSafeSpinLock::new(Vec::new());
static PUBLISHED: AtomicUsize = AtomicUsize::new(0);
/// Publications that were handed the token of `mmap_backing`.
static PUBLISHED_WITH_TOKEN: AtomicUsize = AtomicUsize::new(0);
/// Publications that observed every frame already reverse-mapped.
static PUBLISHED_AFTER_LEAVES: AtomicUsize = AtomicUsize::new(0);
static TOKENS_DROPPED: AtomicUsize = AtomicUsize::new(0);
/// Census answer for the old frames; 0 means "use the real metadata count".
static CENSUS_EXTRA: AtomicUsize = AtomicUsize::new(0);

fn lookup_device_as() -> Option<Arc<AddressSpace>> {
    DEVICE_AS.lock().clone()
}

struct Token;
impl Drop for Token {
    fn drop(&mut self) {
        TOKENS_DROPPED.fetch_add(1, Ordering::AcqRel);
    }
}

/// A device whose frames are relocatable only after publication.
struct Device;
impl FileOps for Device {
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
    fn mmap_backing(&self, offset: u64, len: usize) -> Result<MmapBacking, FsError> {
        let frames = FRAMES.lock();
        let first = (offset / PAGE) as usize;
        let count = len / PAGE as usize;
        let frames = frames
            .get(first..first + count)
            .ok_or(FsError::InvalidData)?
            .to_vec();
        Ok(MmapBacking {
            frames,
            lifetime: Some(Arc::new(Token) as Arc<dyn MmapLifetime>),
            memory_type: narf_memory::MemoryType::WriteBack,
        })
    }
    fn mmap_published(&self, lifetime: Option<&Arc<dyn MmapLifetime>>) {
        PUBLISHED.fetch_add(1, Ordering::AcqRel);
        let any: Option<&dyn core::any::Any> = lifetime.map(|l| l.as_ref() as _);
        let leaves = FRAMES
            .lock()
            .iter()
            .all(|&frame| narf_memory::rmap::owner_count(PhysAddr::new(frame)) == 1);
        if any.is_some_and(|token| token.is::<Token>()) {
            PUBLISHED_WITH_TOKEN.fetch_add(1, Ordering::AcqRel);
        }
        if leaves {
            PUBLISHED_AFTER_LEAVES.fetch_add(1, Ordering::AcqRel);
        }
    }
}

/// Runs with every region table locked, so it may only take leaf locks: each
/// mapped device frame has exactly one metadata alias, plus any injected one.
fn census(phys: u64) -> usize {
    usize::from(FRAMES.lock().contains(&phys)) + CENSUS_EXTRA.load(Ordering::Acquire)
}

fn translated(space: &AddressSpace, va: u64) -> Option<u64> {
    // SAFETY: the test-owned root is live and never activated.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        {
            narf_memory::x86_64::paging::translate(space.root, VirtAddr::new(va)).map(PhysAddr::raw)
        }
        #[cfg(target_arch = "aarch64")]
        {
            narf_memory::aarch64::paging::translate(space.root, VirtAddr::new(va))
                .map(PhysAddr::raw)
        }
    }
}

fn smoke_abi_device_mmap_publishes_then_relocates() -> TestResult {
    let mut owned = Vec::new();
    for _ in 0..4 {
        match narf_memory::alloc_frame() {
            Ok(frame) => owned.push(frame.start_address()),
            Err(_) => {
                for &phys in &owned {
                    narf_memory::free_frame(narf_memory::PhysFrame::new(phys));
                }
                return TestResult::Skip("device frame allocation failed");
            }
        }
    }
    let old: Vec<u64> = owned[..2].iter().map(|p| p.raw()).collect();
    let new: Vec<u64> = owned[2..].iter().map(|p| p.raw()).collect();
    *FRAMES.lock() = old.clone();
    PUBLISHED.store(0, Ordering::Release);
    PUBLISHED_WITH_TOKEN.store(0, Ordering::Release);
    PUBLISHED_AFTER_LEAVES.store(0, Ordering::Release);
    TOKENS_DROPPED.store(0, Ordering::Release);
    CENSUS_EXTRA.store(0, Ordering::Release);
    let result = with_setup(|| {
        // `free_pages_prepare`: a page is not free while it is mapped. The
        // address says which mapping kept its owner.
        let mut mapped_at = None;
        for &phys in &owned {
            narf_memory::rmap::for_each_owner(phys, |owner| mapped_at = Some((phys, owner)));
        }
        if let Some((phys, owner)) = mapped_at {
            let message = alloc::format!(
                "the allocator gave out frame {:#x} that root {:#x} still maps at {:#x}",
                phys.raw(),
                owner.root.raw(),
                owner.va.as_u64()
            );
            return Err(alloc::boxed::Box::leak(message.into_boxed_str()));
        }
        // SAFETY: paging is enabled; the root is owned by this test.
        let space = Arc::new(
            unsafe { AddressSpace::new_for_user() }.map_err(|_| "address space allocation")?,
        );
        drop(DEVICE_AS.replace(Some(space.clone())));
        crate::handlers::install_address_space_lookup(lookup_device_as);
        let outcome = (|| -> Result<(), &'static str> {
            let fd = crate::fd::install(
                FAKE_TASK,
                crate::fd::FdEntry {
                    ops: narf_lib::tcb_arena::TcbArc::new(Device),
                    offset: 0,
                    flags: 0,
                    status_flags: O_RDWR,
                },
            )
            .ok_or("fd install failed")? as u64;
            let base = match call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: 2 * PAGE,
                    arg2: PROT_READ | PROT_WRITE,
                    arg3: MAP_SHARED,
                    arg4: fd,
                    arg5: 0,
                },
            ) {
                Some(addr) if addr > 0 => addr as u64,
                _ => return Err("MAP_SHARED device mmap failed"),
            };
            if PUBLISHED.load(Ordering::Acquire) != 1 {
                return Err("mmap_published was not called once");
            }
            if PUBLISHED_WITH_TOKEN.load(Ordering::Acquire) != 1 {
                return Err("mmap_published did not get the mapping's lifetime token");
            }
            if PUBLISHED_AFTER_LEAVES.load(Ordering::Acquire) != 1 {
                return Err("mmap_published was called before the leaves were there");
            }
            if call(Syscall::MProtect.raw(), a2(base + PAGE, PAGE, PROT_NONE)) != Some(0)
                || translated(&space, base + PAGE).is_some()
            {
                return Err("PROT_NONE did not revoke the second leaf");
            }
            // A driver commit error comes back unchanged; old aliases stay.
            let mut inside = None;
            let failed =
                narf_filesystem::mmap_relocation::relocate(&old, &new, census, &mut || {
                    inside = Some(translated(&space, base));
                    Err(FsError::NoSpace)
                });
            if failed != Err(FsError::NoSpace)
                || inside != Some(None)
                || translated(&space, base) != Some(old[0])
            {
                return Err("driver commit error was not preserved with old aliases");
            }
            // A metadata alias outside the snapshot (fork gap) refuses.
            CENSUS_EXTRA.store(1, Ordering::Release);
            let mut called = false;
            let refused =
                narf_filesystem::mmap_relocation::relocate(&old, &new, census, &mut || {
                    called = true;
                    Ok(())
                });
            CENSUS_EXTRA.store(0, Ordering::Release);
            if refused != Err(FsError::Busy) || called {
                return Err("census shortfall did not refuse before commit");
            }
            narf_filesystem::mmap_relocation::relocate(&old, &new, census, &mut || Ok(()))
                .map_err(|_| "published device mapping refused relocation")?;
            let metadata = space.lookup(VirtAddr::new(base + PAGE)).and_then(|r| {
                r.phys
                    .get(((base + PAGE - r.base.as_u64()) / PAGE) as usize)
                    .copied()
            });
            if translated(&space, base) != Some(new[0])
                || translated(&space, base + PAGE).is_some()
                || metadata.map(PhysAddr::raw) != Some(new[1])
            {
                return Err("relocation did not rebind present and PROT_NONE aliases");
            }
            if call(Syscall::Munmap.raw(), a1(base, 2 * PAGE)) != Some(0) {
                return Err("munmap of the device mapping failed");
            }
            let _ = call(Syscall::Close.raw(), a0(fd));
            if TOKENS_DROPPED.load(Ordering::Acquire) != 1 {
                return Err("munmap did not release the device lifetime token");
            }
            Ok(())
        })();
        crate::handlers::restore_address_space_lookup(None);
        drop(DEVICE_AS.replace(None));
        outcome
    });
    FRAMES.lock().clear();
    for &phys in &owned {
        narf_memory::free_frame(narf_memory::PhysFrame::new(phys));
    }
    result
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_device_mmap_publishes_then_relocates
);

// ── Memory type: a device asks for write-combining through mmap(2) ──────

static WC_FRAMES: IrqSafeSpinLock<Vec<u64>> = IrqSafeSpinLock::new(Vec::new());

/// A device whose `mmap_backing` asks for write-combining, as a Linux
/// driver applies `pgprot_writecombine` to `vm_page_prot`.
struct WcDevice;
impl FileOps for WcDevice {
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
    fn mmap_backing(&self, offset: u64, len: usize) -> Result<MmapBacking, FsError> {
        let frames = WC_FRAMES.lock();
        let first = (offset / PAGE) as usize;
        let count = len / PAGE as usize;
        Ok(MmapBacking {
            frames: frames
                .get(first..first + count)
                .ok_or(FsError::InvalidData)?
                .to_vec(),
            lifetime: None,
            memory_type: narf_memory::MemoryType::WriteCombining,
        })
    }
}

fn wc_census(phys: u64) -> usize {
    usize::from(WC_FRAMES.lock().contains(&phys))
}

/// A physical page that is not System RAM (past every memory block, 1 GiB
/// aligned, at least 4 GiB). Only ever placed in descriptors of a root that
/// is never activated; never dereferenced.
fn non_ram_phys() -> Option<u64> {
    const GIB: u64 = 1 << 30;
    let end = narf_memory::memory_blocks()
        .iter()
        .map(|b| b.start + narf_memory::MEMORY_BLOCK_SIZE)
        .max()
        .unwrap_or(0)
        .max(4 * GIB);
    let phys = end.div_ceil(GIB) * GIB + GIB;
    (!narf_memory::frame::is_system_ram(PhysAddr::new(phys))).then_some(phys)
}

/// The memory-type selector bits of the leaf mapping `va`.
fn leaf_selector(space: &AddressSpace, va: u64) -> Option<u64> {
    // SAFETY: the test-owned root is live and never activated.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        {
            use narf_memory::x86_64::paging::{leaf_flags_at, PtFlags};
            leaf_flags_at(space.root, VirtAddr::new(va))
                .map(|(flags, _)| flags.bits() & PtFlags::CACHE_MASK_4K.bits())
        }
        #[cfg(target_arch = "aarch64")]
        {
            use narf_memory::aarch64::paging::{leaf_flags_at, PtFlags};
            leaf_flags_at(space.root, VirtAddr::new(va))
                .map(|(flags, _)| flags.bits() & PtFlags::ATTR_MASK.bits())
        }
    }
}

fn wc_selector() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        narf_memory::memtype::x86_leaf_bits_4k(narf_memory::MemoryType::WriteCombining).bits()
    }
    #[cfg(target_arch = "aarch64")]
    {
        narf_memory::aarch64::paging::PtFlags::ATTR_NORMAL_NC.bits()
    }
}

/// End to end through `sys_mmap`: a device page gets a write-combining
/// leaf, a RAM page in the same mapping gets write-back (the alias rule),
/// and relocating the device page onto RAM re-derives the type from the
/// new frame — the moved leaf is write-back.
fn smoke_abi_device_mmap_write_combining() -> TestResult {
    let Some(dev) = non_ram_phys() else {
        return TestResult::Skip("no non-RAM physical address to test with");
    };
    let mut owned = Vec::new();
    for _ in 0..2 {
        match narf_memory::alloc_frame() {
            Ok(frame) => owned.push(frame.start_address()),
            Err(_) => {
                for &phys in &owned {
                    narf_memory::free_frame(narf_memory::PhysFrame::new(phys));
                }
                return TestResult::Skip("frame allocation failed");
            }
        }
    }
    let ram = owned[0].raw();
    let relocation_target = owned[1].raw();
    *WC_FRAMES.lock() = alloc::vec![dev, ram];
    let result = with_setup(|| {
        // SAFETY: paging is enabled; the root is owned by this test.
        let space = Arc::new(
            unsafe { AddressSpace::new_for_user() }.map_err(|_| "address space allocation")?,
        );
        drop(DEVICE_AS.replace(Some(space.clone())));
        crate::handlers::install_address_space_lookup(lookup_device_as);
        let outcome = (|| -> Result<(), &'static str> {
            let fd = crate::fd::install(
                FAKE_TASK,
                crate::fd::FdEntry {
                    ops: narf_lib::tcb_arena::TcbArc::new(WcDevice),
                    offset: 0,
                    flags: 0,
                    status_flags: O_RDWR,
                },
            )
            .ok_or("fd install failed")? as u64;
            let base = match call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: 2 * PAGE,
                    arg2: PROT_READ | PROT_WRITE,
                    arg3: MAP_SHARED,
                    arg4: fd,
                    arg5: 0,
                },
            ) {
                Some(addr) if addr > 0 => addr as u64,
                _ => return Err("MAP_SHARED WC device mmap failed"),
            };
            let region_type = space
                .lookup(VirtAddr::new(base))
                .map(|r| r.perms.memory_type());
            if region_type != Some(narf_memory::MemoryType::WriteCombining) {
                return Err("the VMA did not record the device's memory type");
            }
            if translated(&space, base) != Some(dev)
                || leaf_selector(&space, base) != Some(wc_selector())
            {
                return Err("device page is not write-combining");
            }
            if leaf_selector(&space, base + PAGE) != Some(0) {
                return Err("RAM page in a WC mapping is not write-back");
            }
            // Move the device page onto RAM: the rebuilt leaf must follow the
            // new frame and drop to write-back.
            narf_filesystem::mmap_relocation::relocate(
                &[dev],
                &[relocation_target],
                wc_census,
                &mut || Ok(()),
            )
            .map_err(|_| "relocation of the WC page refused")?;
            if translated(&space, base) != Some(relocation_target)
                || leaf_selector(&space, base) != Some(0)
            {
                return Err("WC leaf relocated onto RAM kept a non-WB type");
            }
            if call(Syscall::Munmap.raw(), a1(base, 2 * PAGE)) != Some(0) {
                return Err("munmap of the WC mapping failed");
            }
            let _ = call(Syscall::Close.raw(), a0(fd));
            Ok(())
        })();
        crate::handlers::restore_address_space_lookup(None);
        drop(DEVICE_AS.replace(None));
        outcome
    });
    WC_FRAMES.lock().clear();
    for &phys in &owned {
        narf_memory::free_frame(narf_memory::PhysFrame::new(phys));
    }
    result
}
kernel_test_in!("syscall_abi", smoke_abi_device_mmap_write_combining);

// ── Private PFN mapping: a driver's read-only page alias (xe_oa_mmap) ───

static PFN_FRAMES: IrqSafeSpinLock<Vec<u64>> = IrqSafeSpinLock::new(Vec::new());
static PFN_TOKENS_DROPPED: AtomicUsize = AtomicUsize::new(0);
static PFN_READS: AtomicUsize = AtomicUsize::new(0);
static PFN_MAX_PROT: AtomicUsize = AtomicUsize::new(1);

struct PfnToken;
impl Drop for PfnToken {
    fn drop(&mut self) {
        PFN_TOKENS_DROPPED.fetch_add(1, Ordering::AcqRel);
    }
}

/// `xe_oa_mmap`'s shape: read-only `MAP_PRIVATE` only, `VM_MAYWRITE |
/// VM_MAYEXEC` cleared, `VM_DONTCOPY`, pages remapped from the VMA start.
struct PfnDevice;
impl FileOps for PfnDevice {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        PFN_READS.fetch_add(1, Ordering::AcqRel);
        alloc::boxed::Box::pin(async { Ok(0) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(FsError::BadFd) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: 0,
            blocks: 0,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }
    fn validate_mmap(
        &self,
        _offset: u64,
        _len: usize,
        prot: u32,
        flags: u32,
    ) -> Result<u32, FsError> {
        if prot & 6 != 0 || flags & 1 != 0 {
            return Err(FsError::InvalidData);
        }
        Ok(prot)
    }
    fn mmap_max_prot(&self, _offset: u64) -> u32 {
        PFN_MAX_PROT.load(Ordering::Acquire) as u32
    }
    fn mmap_private_pfn(&self, _offset: u64) -> Option<narf_filesystem::PrivatePfnMap> {
        Some(narf_filesystem::PrivatePfnMap { dont_copy: true })
    }
    fn mmap_backing(&self, _offset: u64, len: usize) -> Result<MmapBacking, FsError> {
        let frames = PFN_FRAMES.lock();
        Ok(MmapBacking {
            frames: frames
                .get(..len / PAGE as usize)
                .ok_or(FsError::InvalidData)?
                .to_vec(),
            lifetime: Some(Arc::new(PfnToken) as Arc<dyn MmapLifetime>),
            memory_type: narf_memory::MemoryType::WriteBack,
        })
    }
}

fn user_read_only(space: &AddressSpace, va: u64) -> bool {
    // SAFETY: the test-owned root is live and never activated.
    unsafe {
        #[cfg(target_arch = "x86_64")]
        {
            use narf_memory::x86_64::paging::{leaf_flags_at, PtFlags};
            leaf_flags_at(space.root, VirtAddr::new(va))
                .is_some_and(|(flags, _)| flags.bits() & PtFlags::WRITABLE.bits() == 0)
        }
        #[cfg(target_arch = "aarch64")]
        {
            // AP[2] set: read-only at every exception level.
            narf_memory::aarch64::paging::leaf_flags_at(space.root, VirtAddr::new(va))
                .is_some_and(|(flags, _)| flags.bits() & (1 << 7) != 0)
        }
    }
}

/// A `MAP_PRIVATE` read-only mapping of driver pages through `mmap(2)`:
/// the leaves alias the driver's frames read-only (never a `read()` copy),
/// mprotect cannot add write or exec (EACCES), mremap refuses growth
/// (EFAULT), DONTUNMAP and private duplication (EINVAL) but shrinks, a fork
/// child does not inherit it (VM_DONTCOPY), close(fd) keeps the file and
/// pages until munmap, and address-space teardown releases them. A driver
/// that admits write is refused (ENODEV) before any VMA exists.
fn smoke_abi_private_pfn_mmap_readonly_dontcopy_dontexpand() -> TestResult {
    const PROT_EXEC: u64 = 4;
    const MAP_PRIVATE: u64 = 2;
    const O_RDONLY: u32 = 0;
    const MREMAP_MAYMOVE: u64 = 1;
    const MREMAP_DONTUNMAP: u64 = 4;
    let mut owned = Vec::new();
    for _ in 0..2 {
        match narf_memory::alloc_frame() {
            Ok(frame) => owned.push(frame.start_address()),
            Err(_) => {
                for &phys in &owned {
                    narf_memory::free_frame(narf_memory::PhysFrame::new(phys));
                }
                return TestResult::Skip("device frame allocation failed");
            }
        }
    }
    for (index, phys) in owned.iter().enumerate() {
        // SAFETY: freshly allocated frames owned by this test, reached
        // through the kernel direct map.
        unsafe { core::ptr::write_bytes(phys.kernel_mut_ptr::<u8>(), 0xa0 + index as u8, 4096) };
    }
    let frames: Vec<u64> = owned.iter().map(|p| p.raw()).collect();
    *PFN_FRAMES.lock() = frames.clone();
    PFN_TOKENS_DROPPED.store(0, Ordering::Release);
    PFN_READS.store(0, Ordering::Release);
    PFN_MAX_PROT.store(1, Ordering::Release);
    let result = with_setup(|| {
        // SAFETY: paging is enabled; the root is owned by this test.
        let space = Arc::new(
            unsafe { AddressSpace::new_for_user() }.map_err(|_| "address space allocation")?,
        );
        drop(DEVICE_AS.replace(Some(space.clone())));
        crate::handlers::install_address_space_lookup(lookup_device_as);
        let device = narf_lib::tcb_arena::TcbArc::new(PfnDevice);
        let install = |device: &narf_lib::tcb_arena::TcbArc<PfnDevice>| {
            crate::fd::install(
                FAKE_TASK,
                crate::fd::FdEntry {
                    ops: device.clone(),
                    offset: 0,
                    flags: 0,
                    status_flags: O_RDONLY,
                },
            )
            .map(u64::from)
            .ok_or("fd install failed")
        };
        let map = |fd: u64, prot: u64, flags: u64| {
            call(
                Syscall::Mmap.raw(),
                SyscallArgs {
                    arg0: 0,
                    arg1: 2 * PAGE,
                    arg2: prot,
                    arg3: flags,
                    arg4: fd,
                    arg5: 0,
                },
            )
        };
        let mremap = |old: u64, old_len: u64, new_len: u64, flags: u64| {
            call(
                Syscall::Mremap.raw(),
                SyscallArgs {
                    arg0: old,
                    arg1: old_len,
                    arg2: new_len,
                    arg3: flags,
                    arg4: 0,
                    arg5: 0,
                },
            )
        };
        let outcome = (|| -> Result<(), &'static str> {
            let fd = install(&device)?;
            // The driver's own refusals come first.
            if map(fd, PROT_READ, MAP_SHARED) != Some(EINVAL)
                || map(fd, PROT_READ | PROT_WRITE, MAP_PRIVATE) != Some(EINVAL)
            {
                return Err("driver mmap refusals were not preserved");
            }
            let base = match map(fd, PROT_READ, MAP_PRIVATE) {
                Some(addr) if addr > 0 => addr as u64,
                _ => return Err("private PFN mmap failed"),
            };
            for (page, &frame) in frames.iter().enumerate() {
                let va = base + page as u64 * PAGE;
                if translated(&space, va) != Some(frame) || !user_read_only(&space, va) {
                    return Err("leaf is not a read-only alias of the driver page");
                }
                // SAFETY: the frame is test-owned and still allocated.
                let byte = unsafe { *PhysAddr::new(frame).kernel_ptr::<u8>().add(4095) };
                if byte != 0xa0 + page as u8 {
                    return Err("mapped page lost the driver's contents");
                }
            }
            let perms = space
                .lookup(VirtAddr::new(base))
                .map(|region| region.perms)
                .ok_or("no VMA")?;
            if !perms.contains(narf_memory::RegionPerms::SHARED)
                || perms.contains(narf_memory::RegionPerms::WRITE)
                || PFN_READS.load(Ordering::Acquire) != 0
            {
                return Err("private PFN VMA copied or became writable");
            }
            // VM_MAYWRITE and VM_MAYEXEC are clear.
            if call(
                Syscall::MProtect.raw(),
                a2(base, 2 * PAGE, PROT_READ | PROT_WRITE),
            ) != Some(EACCES)
                || call(
                    Syscall::MProtect.raw(),
                    a2(base, 2 * PAGE, PROT_READ | PROT_EXEC),
                ) != Some(EACCES)
            {
                return Err("mprotect added write or exec");
            }
            // check_prep_vma: VM_DONTEXPAND growth EFAULT; DONTUNMAP and a
            // private duplicate EINVAL.
            if mremap(base, 2 * PAGE, 3 * PAGE, MREMAP_MAYMOVE) != Some(EFAULT)
                || mremap(base, 2 * PAGE, 3 * PAGE, 0) != Some(EFAULT)
                || mremap(base, 2 * PAGE, 2 * PAGE, MREMAP_MAYMOVE | MREMAP_DONTUNMAP)
                    != Some(EINVAL)
                || mremap(base, 0, 2 * PAGE, MREMAP_MAYMOVE) != Some(EINVAL)
                || translated(&space, base) != Some(frames[0])
            {
                return Err("mremap expanded or duplicated the PFN mapping");
            }
            // dup_mmap skips VM_DONTCOPY: the child has neither the VMA nor
            // its owner, the parent keeps both. Memory's fork hook (installed
            // at boot) withholds the owner; completion removes the region.
            // SAFETY: paging is live; the child is an inactive copy.
            let child = unsafe { space.clone_for_fork() }.map_err(|_| "clone_for_fork failed")?;
            crate::mapped_file::finish_fork_address_space(&child)
                .map_err(|_| "fork completion failed")?;
            if child.lookup(VirtAddr::new(base)).is_some()
                || crate::mapped_file::private_pfn_at(child.identity(), base)
                || space.lookup(VirtAddr::new(base)).is_none()
                || !crate::mapped_file::private_pfn_at(space.identity(), base)
            {
                return Err("fork child inherited the DONTCOPY mapping");
            }
            drop(child);
            if PFN_TOKENS_DROPPED.load(Ordering::Acquire) != 0 {
                return Err("fork released the parent's page hold");
            }
            // close(fd) while mapped: the VMA keeps the file and the pages.
            if call(Syscall::Close.raw(), a0(fd)) != Some(0)
                || narf_lib::tcb_arena::TcbArc::strong_count(&device) != 2
                || translated(&space, base) != Some(frames[0])
            {
                return Err("close dropped the mapped file");
            }
            // Shrinking a DONTEXPAND VMA is allowed and keeps the head.
            if mremap(base, 2 * PAGE, PAGE, 0) != Some(base as i64)
                || translated(&space, base + PAGE).is_some()
                || PFN_TOKENS_DROPPED.load(Ordering::Acquire) != 0
            {
                return Err("shrink was refused or released the remaining page");
            }
            if call(Syscall::Munmap.raw(), a1(base, PAGE)) != Some(0)
                || PFN_TOKENS_DROPPED.load(Ordering::Acquire) != 1
                || narf_lib::tcb_arena::TcbArc::strong_count(&device) != 1
            {
                return Err("munmap did not release the file and page hold");
            }
            // A driver that leaves VM_MAYWRITE set is a contract violation.
            PFN_MAX_PROT.store(3, Ordering::Release);
            let fd = install(&device)?;
            let refused = map(fd, PROT_READ, MAP_PRIVATE);
            PFN_MAX_PROT.store(1, Ordering::Release);
            if refused != Some(ENODEV) || PFN_TOKENS_DROPPED.load(Ordering::Acquire) != 1 {
                return Err("a writable private PFN provider was mapped");
            }
            // Address-space teardown (exit) releases a live mapping's hold.
            if !matches!(map(fd, PROT_READ, MAP_PRIVATE), Some(addr) if addr > 0) {
                return Err("second private PFN mmap failed");
            }
            let _ = call(Syscall::Close.raw(), a0(fd));
            Ok(())
        })();
        crate::handlers::restore_address_space_lookup(None);
        drop(DEVICE_AS.replace(None));
        drop(space);
        if outcome.is_ok()
            && (PFN_TOKENS_DROPPED.load(Ordering::Acquire) != 2
                || narf_lib::tcb_arena::TcbArc::strong_count(&device) != 1)
        {
            return Err("address-space teardown kept the page hold");
        }
        outcome
    });
    PFN_FRAMES.lock().clear();
    for &phys in &owned {
        narf_memory::free_frame(narf_memory::PhysFrame::new(phys));
    }
    result
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_private_pfn_mmap_readonly_dontcopy_dontexpand
);

// ── An object that gives out its pages with the faults (`vm_ops->fault`) ─

static OBJECT_FRAMES: IrqSafeSpinLock<Vec<u64>> = IrqSafeSpinLock::new(Vec::new());
/// The aliases that mappings hold of the frames, all together.
static OBJECT_ALIASES: AtomicUsize = AtomicUsize::new(0);
static OBJECT_FAULTS: AtomicUsize = AtomicUsize::new(0);
static OBJECT_PURGED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

fn retain_object_frame(phys: u64) -> bool {
    let ours = OBJECT_FRAMES.lock().contains(&phys);
    if ours {
        OBJECT_ALIASES.fetch_add(1, Ordering::AcqRel);
    }
    ours
}

fn release_object_frame(phys: u64) -> bool {
    let ours = OBJECT_FRAMES.lock().contains(&phys);
    if ours {
        OBJECT_ALIASES.fetch_sub(1, Ordering::AcqRel);
    }
    ours
}

/// The object, as the file that serves its faults.
struct Object;
impl FileOps for Object {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(FsError::InvalidData) })
    }
    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        alloc::boxed::Box::pin(async { Err(FsError::InvalidData) })
    }
    fn stat(&self) -> Stat {
        Stat {
            size: OBJECT_FRAMES.lock().len() as u64 * PAGE,
            blocks: 0,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }
    fn mmap_backing_identity(&self) -> usize {
        core::ptr::addr_of!(OBJECT_FRAMES) as usize
    }
    fn supports_mmap_fault(&self) -> bool {
        true
    }
    fn mmap_fault_policy(&self) -> narf_filesystem::MmapFaultPolicy {
        narf_filesystem::MmapFaultPolicy {
            around: 512,
            kill: false,
        }
    }
    fn mmap_fault_async<'a>(&'a self, offset: u64) -> FsFuture<'a, u64> {
        alloc::boxed::Box::pin(async move {
            OBJECT_FAULTS.fetch_add(1, Ordering::AcqRel);
            if OBJECT_PURGED.load(Ordering::Acquire) {
                return Err(FsError::BadAddress);
            }
            let frame = OBJECT_FRAMES
                .lock()
                .get((offset / PAGE) as usize)
                .copied()
                .ok_or(FsError::BadAddress)?;
            retain_object_frame(frame);
            Ok(frame)
        })
    }
}

/// The device: it shows its [`Object`], and refuses a mapping past its end.
struct ObjectDevice;
impl FileOps for ObjectDevice {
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
    fn mmap_object(
        &self,
        offset: u64,
        len: usize,
    ) -> Option<Result<narf_filesystem::MmapObject, FsError>> {
        if offset + len as u64 > Object.stat().size {
            return Some(Err(FsError::InvalidData));
        }
        Some(Ok(narf_filesystem::MmapObject {
            file: narf_lib::tcb_arena::TcbArc::new(Object),
            memory_type: narf_memory::MemoryType::WriteBack,
            vm_flags: narf_filesystem::MmapVmFlags {
                dont_dump: true,
                dont_expand: true,
                io: true,
                pfn_map: true,
                ..narf_filesystem::MmapVmFlags::default()
            },
        }))
    }
}

/// A mapping of such an object has no page until the first access, takes the pages
/// around that one too, and loses them all when the device takes them back. The
/// next access asks the device again, and gets its refusal.
fn smoke_abi_device_mmap_object_faults_and_unmaps() -> TestResult {
    let mut owned = Vec::new();
    for _ in 0..3 {
        match narf_memory::alloc_frame() {
            Ok(frame) => owned.push(frame.start_address()),
            Err(_) => {
                for &phys in &owned {
                    narf_memory::free_frame(narf_memory::PhysFrame::new(phys));
                }
                return TestResult::Skip("device frame allocation failed");
            }
        }
    }
    let frames: Vec<u64> = owned.iter().map(|p| p.raw()).collect();
    *OBJECT_FRAMES.lock() = frames.clone();
    OBJECT_ALIASES.store(0, Ordering::Release);
    OBJECT_FAULTS.store(0, Ordering::Release);
    OBJECT_PURGED.store(false, Ordering::Release);
    let result = with_setup(|| {
        narf_filesystem::mmap_relocation::register_alias_hooks(
            retain_object_frame,
            release_object_frame,
        )
        .map_err(|_| "no room for the device's alias hooks")?;
        // SAFETY: paging is enabled; the root is owned by this test.
        let space = Arc::new(
            unsafe { AddressSpace::new_for_user() }.map_err(|_| "address space allocation")?,
        );
        drop(DEVICE_AS.replace(Some(space.clone())));
        crate::handlers::install_address_space_lookup(lookup_device_as);
        let outcome = object_mapping(&space, &frames);
        crate::handlers::restore_address_space_lookup(None);
        drop(DEVICE_AS.replace(None));
        outcome
    });
    OBJECT_FRAMES.lock().clear();
    for &phys in &owned {
        narf_memory::free_frame(narf_memory::PhysFrame::new(phys));
    }
    result
}

fn object_mapping(space: &AddressSpace, frames: &[u64]) -> Result<(), &'static str> {
    let fd = crate::fd::install(
        FAKE_TASK,
        crate::fd::FdEntry {
            ops: narf_lib::tcb_arena::TcbArc::new(ObjectDevice),
            offset: 0,
            flags: 0,
            status_flags: O_RDWR,
        },
    )
    .ok_or("fd install failed")? as u64;
    let map = |offset: u64, len: u64| {
        call(
            Syscall::Mmap.raw(),
            SyscallArgs {
                arg0: 0,
                arg1: len,
                arg2: PROT_READ | PROT_WRITE,
                arg3: MAP_SHARED,
                arg4: fd,
                arg5: offset,
            },
        )
    };
    if map(0, 4 * PAGE).is_some_and(|addr| addr > 0) {
        return Err("a mapping past the object's end was accepted");
    }
    let base = match map(0, 3 * PAGE) {
        Some(addr) if addr > 0 => addr as u64,
        _ => return Err("mmap of a device object failed"),
    };
    let second = match map(PAGE, PAGE) {
        Some(addr) if addr > 0 => addr as u64,
        _ => return Err("mmap of a part of a device object failed"),
    };
    let resident = || {
        [base, base + PAGE, base + 2 * PAGE, second]
            .iter()
            .filter(|&&va| translated(space, va).is_some())
            .count()
    };
    if resident() != 0 || OBJECT_FAULTS.load(Ordering::Acquire) != 0 {
        return Err("mmap asked the object for pages");
    }
    let touch = |va: u64| {
        // SAFETY: the test-owned root is live and no CPU runs in it.
        unsafe { space.demand_alloc_page(VirtAddr::new(va)) }
    };
    touch(base + PAGE).map_err(|_| "the first access got no page")?;
    if translated(space, base + PAGE) != Some(frames[1])
        || translated(space, base) != Some(frames[0])
        || translated(space, base + 2 * PAGE) != Some(frames[2])
        || translated(space, second).is_some()
    {
        return Err("the first access did not bring in the pages around it");
    }
    touch(second).map_err(|_| "the second mapping got no page")?;
    if translated(space, second) != Some(frames[1]) || OBJECT_ALIASES.load(Ordering::Acquire) != 4 {
        return Err("the second mapping does not show the object's page");
    }
    // Taken back while both mappings stay: a later access asks again.
    let identity = Object.mmap_backing_identity();
    crate::mapped_file::unmap_object_in(space, identity);
    if resident() != 0 || OBJECT_ALIASES.load(Ordering::Acquire) != 0 {
        return Err("unmap left a page of the object in a mapping");
    }
    touch(base).map_err(|_| "a page taken back did not come again")?;
    OBJECT_PURGED.store(true, Ordering::Release);
    narf_filesystem::mmap_relocation::unmap(identity);
    if resident() != 0 || OBJECT_ALIASES.load(Ordering::Acquire) != 0 {
        return Err("the installed hook left a page of the object in a mapping");
    }
    if touch(base).is_ok() || touch(second).is_ok() || resident() != 0 {
        return Err("an access to a purged object did not fail");
    }
    // The mappings are still there, and go with munmap.
    if call(Syscall::Munmap.raw(), a1(base, 3 * PAGE)) != Some(0)
        || call(Syscall::Munmap.raw(), a1(second, PAGE)) != Some(0)
    {
        return Err("munmap of a device object failed");
    }
    let _ = call(Syscall::Close.raw(), a0(fd));
    Ok(())
}
kernel_test_in!(
    "syscall_abi",
    smoke_abi_device_mmap_object_faults_and_unmaps
);
