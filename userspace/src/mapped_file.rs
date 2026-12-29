// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Lifetime and fault-source tracking for file/device mappings.
//!
//! Address-space regions store physical frames but intentionally do not depend
//! on filesystem objects. Keep the backing open-file description alive here
//! until the last process mapping disappears, matching Linux's VMA-held file
//! reference without adding a filesystem dependency to the memory TCB.
//!
//! That reference is **load-bearing for memory safety**, not only for
//! writeback. A file whose frames are aliased into userspace `MAP_SHARED` —
//! `mmap_frames` or `mmap_fault` — must outlive every mapping of them, or
//! teardown returns user-mapped frames to the buddy and userspace keeps a
//! writable window onto whatever is allocated next. `/dev/fb0` and perf's ring
//! are accidentally safe (device memory that is never in the buddy; a ring
//! that lives as long as the task); a BPF arena is not, which is what turned
//! this table from bookkeeping into the thing that makes `Arena::drop` sound.
//! `memory/src/bpf_arena.rs`'s `Arena::drop` names the test that pins it.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use narf_filesystem::{FileOps, FsError, FsFuture, MmapLifetime, Mode, Stat};
use narf_lib::sync::{IrqSafeSpinLock, IrqSafeSpinLockGuard};
use narf_memory::shmem::ShmemError;
use narf_memory::shmem_object::ShmemObject;
use narf_memory::{
    AddressSpace, AddressSpaceError, FileFaultError, MappingReceipt, PhysAddr, RegionPerms,
    VirtAddr, VmaAdvice, ZapOutcome,
};

use crate::fd::{Description, OpenFileDescription};

#[path = "mapped_file/futex_index.rs"]
mod futex_index;
pub(crate) use futex_index::{Identity as SharedFutexIdentity, Key as SharedFutexKey};

/// The unnamed shmem inode behind one `MAP_SHARED | MAP_ANONYMOUS` mapping.
///
/// This deliberately is not a full MemFs inode. Linux uses an unlinked shmem
/// file here, but the hot stress-ng shape creates tens of thousands of
/// three-page objects: giving every one its own superblock, quota tables,
/// xattrs and timestamps makes kernel metadata rival the resident
/// pages. A [`ShmemObject`] has a list as long as its pages need.
struct AnonymousSharedFile {
    len: u64,
    object: ShmemObject,
}

/// What a fault, or a system call, says of an object's page that cannot be had.
pub(crate) fn shmem_fs_error(error: ShmemError) -> FsError {
    match error {
        ShmemError::NoMemory(_) => FsError::OutOfMemory,
        ShmemError::NoRoom => FsError::NoSpace,
        ShmemError::PastEnd => FsError::BadAddress,
        ShmemError::Io => FsError::Io(narf_block::BlockError::IOError),
        ShmemError::Busy => FsError::Busy,
    }
}

impl FileOps for AnonymousSharedFile {
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async { Err(FsError::Unsupported) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: self.len,
            blocks: 0,
            mode: Mode::FILE_RW,
            mtime_cycles: 0,
        }
    }

    fn mmap_is_ram(&self) -> bool {
        true
    }

    fn with_shared_policy(&self, f: &mut dyn FnMut(&narf_memory::SharedPolicy)) -> bool {
        f(self.object.policy());
        true
    }

    fn is_shmem(&self) -> bool {
        true
    }

    fn as_any(&self) -> Option<&dyn core::any::Any> {
        Some(self)
    }

    fn read_ahead<'a>(&'a self, offset: u64, len: u64, _needed: u64) -> FsFuture<'a, ()> {
        Box::pin(async move {
            let end = offset.saturating_add(len).div_ceil(4096);
            narf_memory::shmem::read_ahead(self.object.file(), offset >> 12, end);
            Ok(())
        })
    }

    /// For the pages in swap that `smaps` shows.
    fn cachestat_range(&self, first: u64, last: u64) -> Option<narf_filesystem::CacheStat> {
        let (nr_cache, nr_evicted) = self.object.usage(first, last.saturating_add(1));
        Some(narf_filesystem::CacheStat {
            nr_cache,
            nr_dirty: 0,
            nr_writeback: 0,
            nr_evicted,
            nr_recently_evicted: 0,
        })
    }

    fn supports_mmap_fault(&self) -> bool {
        true
    }

    fn mmap_fault(&self, offset: u64) -> Result<u64, FsError> {
        if offset & 0xfff != 0 {
            return Err(FsError::BadAddress);
        }
        (self.object.map(offset >> 12))
            .map(PhysAddr::raw)
            .map_err(shmem_fs_error)
    }
}

/// Have up to `pages` pages of `ops`, which [`new_anonymous_shared_file`] made, written to
/// swap.
#[cfg(all(feature = "kernel-test", target_arch = "x86_64"))]
pub(crate) fn __test_write_out_anonymous(ops: &dyn FileOps, pages: usize) -> usize {
    ops.as_any()
        .and_then(|file| file.downcast_ref::<AnonymousSharedFile>())
        .map_or(0, |file| file.object.write_out(pages))
}

/// `shmem_zero_setup` for a mapping of `len` bytes, in `space`. It counts in
/// `vm_committed_as` with its whole size, or with `no_reserve` (`VM_NORESERVE`) page
/// by page as it gets them.
pub(crate) fn new_anonymous_shared_file(
    len: u64,
    no_reserve: bool,
    space: &AddressSpace,
) -> Result<Arc<dyn FileOps>, FsError> {
    use narf_memory::commit::SharedCommit;

    let commit = if no_reserve {
        SharedCommit::by_page()
    } else {
        // `shmem_acct_size`.
        SharedCommit::of_size(len, Some(space.total_vm())).map_err(|_| FsError::OutOfMemory)?
    };
    let object = ShmemObject::new(len.div_ceil(4096), commit);
    Arc::try_new(AnonymousSharedFile { len, object })
        .map(|file| file as Arc<dyn FileOps>)
        .map_err(|_| FsError::OutOfMemory)
}

/// Snapshot process roots; the memory transaction's metadata census refuses
/// roots still being built by fork or retiring outside this snapshot.
pub(crate) fn relocate_device_frames(
    old: &[u64],
    new: &[u64],
    aliases: fn(u64) -> usize,
    commit: &mut dyn FnMut() -> Result<(), FsError>,
) -> Result<(), FsError> {
    let mut spaces = crate::handlers::all_address_spaces();
    if let Some(current) = crate::handlers::active_user_as() {
        if !spaces.iter().any(|space| Arc::ptr_eq(space, &current)) {
            spaces.push(current);
        }
    }
    let old: Vec<_> = old.iter().copied().map(PhysAddr::new).collect();
    let new: Vec<_> = new.iter().copied().map(PhysAddr::new).collect();
    let mut failure = None;
    // SAFETY: the driver retains both allocations and card admission through
    // this synchronous call. Process Arc snapshots retain live roots; the
    // external-frame census covers unpublished fork metadata too.
    let result = unsafe {
        narf_memory::address_space::with_revoked_shared_frames(&spaces, &old, &new, aliases, || {
            match commit() {
                Ok(()) => Ok(()),
                Err(error) => {
                    failure = Some(error);
                    Err(AddressSpaceError::NotImplemented)
                }
            }
        })
    };
    if let Some(error) = failure {
        return Err(error);
    }
    result.map_err(|error| match error {
        AddressSpaceError::AllocationFailed => FsError::OutOfMemory,
        _ => FsError::Busy,
    })
}

/// The device-revocation half of the same bridge (Linux
/// `unmap_mapping_range` for a runtime-suspending device): every process
/// root, plus the active one, is the snapshot the memory census checks.
/// Installs the refault waiter first, so a fault on the range can park.
pub(crate) fn revoke_device_frames(
    start: u64,
    len: u64,
    census: narf_memory::address_space::DeviceAliasCensus,
    refault: Arc<dyn narf_memory::address_space::DeviceFrameRefault>,
) -> Result<narf_memory::address_space::DeviceFrameRevocation, FsError> {
    install_device_refault_wait();
    let mut spaces = crate::handlers::all_address_spaces();
    if let Some(current) = crate::handlers::active_user_as() {
        if !spaces.iter().any(|space| Arc::ptr_eq(space, &current)) {
            spaces.push(current);
        }
    }
    // SAFETY: the driver owns the aperture and its alias census for as long
    // as the returned handle lives; the snapshot's Arcs keep roots live and
    // the census covers unpublished fork metadata.
    unsafe {
        narf_memory::address_space::revoke_device_frames(
            &spaces,
            PhysAddr::new(start),
            len,
            census,
            refault,
        )
    }
    .map_err(|error| match error {
        AddressSpaceError::AllocationFailed => FsError::OutOfMemory,
        AddressSpaceError::AlignmentMismatch => FsError::InvalidData,
        _ => FsError::Busy,
    })
}

/// Make faults on revoked device frames park instead of failing. Installed
/// on the device mmap path and before every revocation.
pub(crate) fn install_device_refault_wait() {
    narf_memory::address_space::install_refault_wait(Some(wait_device_refault));
}

/// Parks the faulting own-stack task on the driver's refault, exactly as a
/// file fault parks on its read (`demand_frame`).
fn wait_device_refault(
    future: narf_memory::address_space::DeviceRefaultFuture,
) -> Option<Result<(), narf_memory::address_space::DeviceRefaultError>> {
    crate::handlers::poll_io_to_completion(future)
}

#[derive(Clone)]
struct FileWriteback {
    offset: u64,
    /// Materialized prefix of this VMA. Missing tail entries are unfaulted,
    /// exactly like the corresponding FILE_DEMAND Region backing.
    phys: Vec<PhysAddr>,
}

fn clone_writeback_window(
    source: &[PhysAddr],
    first: usize,
    pages: usize,
) -> Result<Vec<PhysAddr>, AddressSpaceError> {
    let requested_end = first
        .checked_add(pages)
        .ok_or(AddressSpaceError::AllocationFailed)?;
    let materialized_end = requested_end.min(source.len());
    let slice = source
        .get(first.min(materialized_end)..materialized_end)
        .ok_or(AddressSpaceError::Unmapped)?;
    let mut phys = Vec::new();
    phys.try_reserve_exact(slice.len())
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
    phys.extend_from_slice(slice);
    Ok(phys)
}

/// One mapping-owner row's membership in its file's reverse map — Linux
/// `address_space->i_mmap`, the list a truncate walks to find the VMAs of
/// the file it is shrinking.
///
/// Every row holds one. Creating a row (or splitting, aliasing, relocating
/// or forking one) enrols the row's address space under the file's
/// identity; dropping the row takes it out again. A row cannot be built
/// without one, so the map cannot miss a mapper.
///
/// What it buys: [`truncate_file_mappings`] used to take the VMA
/// transaction of EVERY address space in the system, for every truncate of
/// any file — an `open(O_TRUNC)` of a tmpfs file nobody has ever mapped
/// included. That transaction is an interrupts-off spinlock held for the
/// whole of a VMA operation, so one process in a long `munmap` made every
/// shell redirection in the system spin with interrupts off until it was
/// done. With the reverse map a file nobody maps costs one atomic load,
/// and a mapped file's truncate waits only for the processes that map it.
struct FileMapper {
    identity: usize,
    space: u64,
}

const FILE_MAPPER_SHARDS: usize = 64;
const MAPPED_FILTER_BUCKETS: usize = 16 * 1024;

/// `(file identity, address space) -> rows`, sharded by file. Each shard's
/// lock is held for one map operation and nothing else.
static FILE_MAPPERS: [IrqSafeSpinLock<BTreeMap<(usize, u64), usize>>; FILE_MAPPER_SHARDS] =
    [const { IrqSafeSpinLock::new(BTreeMap::new()) }; FILE_MAPPER_SHARDS];

/// Counting filter over the identities that have a row anywhere: zero
/// means nobody maps the file, decided without a lock.
static MAPPED_FILTER: [core::sync::atomic::AtomicU32; MAPPED_FILTER_BUCKETS] =
    [const { core::sync::atomic::AtomicU32::new(0) }; MAPPED_FILTER_BUCKETS];

fn mapper_hash(identity: usize) -> u64 {
    (identity as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

fn mapper_shard(identity: usize) -> &'static IrqSafeSpinLock<BTreeMap<(usize, u64), usize>> {
    &FILE_MAPPERS[(mapper_hash(identity) >> 58) as usize % FILE_MAPPER_SHARDS]
}

fn mapped_filter(identity: usize) -> &'static core::sync::atomic::AtomicU32 {
    &MAPPED_FILTER[(mapper_hash(identity) >> 32) as usize % MAPPED_FILTER_BUCKETS]
}

impl FileMapper {
    fn new(ops: &dyn FileOps, space: u64) -> Self {
        Self::enrol(ops.mmap_backing_identity(), space)
    }

    /// The same file mapped by another address space (`fork`).
    fn for_space(&self, space: u64) -> Self {
        Self::enrol(self.identity, space)
    }

    fn enrol(identity: usize, space: u64) -> Self {
        // The filter first: from here a truncate looks in the map.
        mapped_filter(identity).fetch_add(1, Ordering::AcqRel);
        *mapper_shard(identity)
            .lock()
            .entry((identity, space))
            .or_insert(0) += 1;
        Self { identity, space }
    }
}

impl Clone for FileMapper {
    fn clone(&self) -> Self {
        Self::enrol(self.identity, self.space)
    }
}

impl Drop for FileMapper {
    fn drop(&mut self) {
        {
            let mut shard = mapper_shard(self.identity).lock();
            let key = (self.identity, self.space);
            if let Some(rows) = shard.get_mut(&key) {
                *rows -= 1;
                if *rows == 0 {
                    shard.remove(&key);
                }
            }
        }
        mapped_filter(self.identity).fetch_sub(1, Ordering::AcqRel);
    }
}

/// The address spaces that map the file `identity`. Empty — and decided
/// without taking any lock or looking at any address space — for a file
/// nobody maps.
fn file_mappers(identity: usize) -> Vec<u64> {
    if mapped_filter(identity).load(Ordering::Acquire) == 0 {
        return Vec::new();
    }
    mapper_shard(identity)
        .lock()
        .range((identity, 0)..=(identity, u64::MAX))
        .map(|((_, space), _)| *space)
        .collect()
}

/// Every user mapping of the given pages of file `anchor`: per address
/// space that maps the file (the reverse map), the `(virtual address,
/// frame)` of each page it maps. Linux `rmap_walk` over `mapping->i_mmap`.
/// One address space and the `(virtual address, frame)` pairs it maps.
type SpaceMappings = (Arc<narf_memory::AddressSpace>, Vec<(u64, PhysAddr)>);

fn page_mappings(anchor: usize, pages: &[(u64, PhysAddr)]) -> Vec<SpaceMappings> {
    let spaces = file_mappers(anchor);
    if spaces.is_empty() || pages.is_empty() {
        return Vec::new();
    }
    let mut all = crate::handlers::all_address_spaces();
    if let Some(current) = crate::handlers::active_user_as() {
        if !all.iter().any(|space| Arc::ptr_eq(space, &current)) {
            all.push(current);
        }
    }
    let mut out = Vec::new();
    for space in all {
        let id = space.identity();
        if !spaces.contains(&id) {
            continue;
        }
        let Some(bucket) = existing_mapping_owners(id) else {
            continue;
        };
        let mut hits = Vec::new();
        {
            let owners = bucket.lock();
            for row in owners.iter().filter(|row| {
                row.mapper.identity == anchor && !row.private_copy && row.pfn.is_none()
            }) {
                for (offset, phys) in pages {
                    if *offset >= row.file_offset && *offset - row.file_offset < row.len {
                        hits.push((row.base + (*offset - row.file_offset), *phys));
                    }
                }
            }
        }
        if !hits.is_empty() {
            out.push((space, hits));
        }
    }
    out
}

/// Re-install every mapping's PTE for these pages from the cache's current
/// answer — read-only, for a page writeback has just marked clean (Linux
/// `folio_mkclean`). When this returns no CPU can store to them without a
/// write-notify fault.
pub(super) fn write_protect_pages(anchor: usize, pages: &[(u64, PhysAddr)]) {
    for (space, hits) in page_mappings(anchor, pages) {
        for (vaddr, phys) in hits {
            // SAFETY: `space` is a live address space held by its `Arc`;
            // `refresh_shared_page` re-resolves the page under the region
            // lock and only touches a PTE that still maps `phys`.
            let _ = unsafe { space.refresh_shared_page(narf_memory::VirtAddr::new(vaddr), phys) };
        }
    }
}

/// The filesystem page cache's `folio_mkclean` hook
/// (`narf_filesystem::page_cache::install_mkclean_hook`): writeback cleared
/// the dirty flag of the folio at byte `offset` of the file `anchor`, frame
/// `phys`, and is about to write it.
pub(super) fn mkclean_page(anchor: usize, offset: u64, phys: u64) {
    write_protect_pages(anchor, &[(offset, PhysAddr::new(phys))]);
}

/// Dirty tracking for writable shared file mappings: the memory crate asks
/// this module whether a shared page's PTE may be writable and tells it of
/// the first store to one that is not. Installed before the first region
/// that needs it exists.
pub(crate) fn track_shared_writes() {
    writeback::register_shrinker();
}

/// Pages one hold of a mapper's VMA transaction may unmap. That
/// transaction is an interrupts-off spinlock, and every zap under it ends
/// in a cross-CPU TLB shootdown; a fault in the same address space and every
/// other CPU waiting on an IPI wait for the whole hold. A soak that held it
/// across thousands of single-page zaps saw nine CPUs report hard lockups
/// at once.
const UNMAP_PAGES_PER_HOLD: u64 = 16;

/// Remove these pages from every mapping that maps them, keeping the VMAs:
/// a later access refaults from the cache or the file (Linux
/// `try_to_unmap`). Each removal releases the mapping's hold on the page.
///
/// Neighbouring pages are unmapped as one range (one TLB shootdown), at
/// most [`UNMAP_PAGES_PER_HOLD`] pages per hold of the address space's VMA
/// transaction, which is released between holds. A page of an `mlock`ed mapping
/// stays (`VM_LOCKED` in `try_to_unmap_one`).
pub(super) fn unmap_pages(anchor: usize, pages: &[(u64, PhysAddr)]) {
    for (space, mut hits) in page_mappings(anchor, pages) {
        let id = space.identity();
        hits.retain(|(vaddr, _)| {
            space
                .page_backing(narf_memory::VirtAddr::new(*vaddr))
                .is_some_and(|(perms, _)| !perms.contains(narf_memory::RegionPerms::LOCKED))
        });
        hits.sort_unstable_by_key(|(vaddr, _)| *vaddr);
        let mut index = 0;
        while index < hits.len() {
            let base = hits[index].0;
            let mut pages = 1u64;
            while index + (pages as usize) < hits.len()
                && pages < UNMAP_PAGES_PER_HOLD
                && hits[index + pages as usize].0 == base + pages * 4096
            {
                pages += 1;
            }
            index += pages as usize;
            space.with_vma_transaction(|| {
                narf_memory::with_address_space_shared_mapping_transaction(id, || {
                    let _ = publish_current_zap(id, base, pages * 4096, || {
                        // SAFETY: the enclosing closures hold this address
                        // space's VMA and shared-owner transactions in order.
                        unsafe {
                            space.zap_mapping_range_locked_for_syscall_with_shared(
                                narf_memory::VirtAddr::new(base),
                                pages * 4096,
                                true,
                            )
                        }
                    });
                })
            });
        }
        // The zap may have had to unmap a range whole.
        release_retired(id);
    }
}

/// Address spaces whose VMA transaction [`truncate_file_mappings`] has
/// taken. Kernel tests read it to show which truncates take none.
pub(crate) static TRUNCATE_SPACE_VISITS: AtomicU64 = AtomicU64::new(0);

/// The filesystem page cache's `try_to_unmap` hook
/// (`narf_filesystem::page_cache::install_unmap_hook`): the frames `pages`, each
/// with its byte offset in the file `anchor`, are out of the cache.
fn unmap_cached_pages(anchor: usize, pages: &[(u64, u64)]) {
    let pages: Vec<(u64, PhysAddr)> = pages
        .iter()
        .map(|&(offset, phys)| (offset, PhysAddr::new(phys)))
        .collect();
    unmap_pages(anchor, &pages);
}

struct MappingOwner {
    /// This row's place in its file's reverse map.
    mapper: FileMapper,
    base: u64,
    len: u64,
    /// File offset of `base`. Needed by [`demand_frame`] to turn a faulting
    /// address back into the file offset `FileOps::mmap_fault` expects, and
    /// therefore adjusted wherever `base` moves (`punch`).
    file_offset: u64,
    ops: Arc<dyn FileOps>,
    /// Stable shared-futex object identity, captured before publication.
    /// Splits, aliases and fork inherit it with the owner reference.
    futex_identity: Option<SharedFutexIdentity>,
    /// Optional per-object backing owner. The open file alone is insufficient
    /// for multiplexed devices such as DRM, where GEM_CLOSE removes one buffer
    /// while the fd and other resources remain live.
    lifetime: Option<Arc<dyn MmapLifetime>>,
    /// Generic `MAP_PRIVATE` file mapping. Its demand hook returns a freshly
    /// allocated frame owned by the VMA instead of a page-cache/device frame
    /// carrying an external mapping hold.
    private_copy: bool,
    /// Ordinary file MAP_SHARED mappings use private physical frames as a
    /// fallback when the filesystem cannot expose cache pages directly. Keep
    /// their frame list so fsync/msync can copy dirty bytes back to FileOps.
    /// Device mappings leave this `None`: they already alias device memory.
    writeback: Option<FileWriteback>,
    /// File offset at and beyond which this mapping must read as zero, even
    /// though the file has bytes there — `binfmt_elf`'s `padzero()` window.
    ///
    /// An ELF segment whose `p_memsz` exceeds its `p_filesz` ends its file
    /// image mid-page, and the rest of that page is `.bss`: it must read as
    /// zero, while the file almost always continues with the next segment or
    /// the section headers. Linux zeroes it with `clear_user` right after
    /// `elf_map`, which faults the page in and clears the tail of the private
    /// copy; doing it here instead keeps the page lazy and reaches the same
    /// bytes. Honoured only for `private_copy` mappings — zeroing a shared
    /// page-cache page would corrupt the file for everyone.
    ///
    /// Absolute in the FILE, not relative to `base`, so `punch` moving `base`
    /// and `file_offset` cannot invalidate it.
    zero_from: Option<u64>,
    /// `vma->vm_file`: the open file that was mapped, which is closed with the last
    /// of its descriptors and mappings. Given back with the last user of the
    /// address space ([`release_files`]).
    file: Option<Description>,
    /// `/proc/<pid>/maps` identity of the mapped file, captured at `mmap`.
    /// `None` when the creator recorded none (the exec loader's segments,
    /// whose identity lives in the exec image table). Shared by `Arc` so
    /// splits, moves and fork copy it without allocating.
    provenance: Option<Arc<MappingProvenance>>,
    /// A read-only private PFN mapping (`FileOps::mmap_private_pfn`): the
    /// VMA is `VM_PFNMAP | VM_DONTEXPAND` without `VM_MAYSHARE`. Splits and
    /// moves keep it.
    pfn: Option<narf_filesystem::PrivatePfnMap>,
    /// The driver's `vm_flags` and `may_split` refusal
    /// (`FileOps::mmap_vm_flags`, perf rings): `VM_DONTCOPY` leaves the
    /// mapping out of a fork child ([`fork_address_space`]), `VM_DONTDUMP`
    /// out of a core dump ([`dont_dump_ranges`]), `VM_DONTEXPAND` refuses
    /// `mremap` growth and `MREMAP_DONTUNMAP` ([`dont_expand_at`]), and
    /// `no_split` refuses every operation that would cut the row
    /// ([`split_refused`]). `VM_IO | VM_PFNMAP` refuse `get_user_pages`
    /// ([`gup_refused_at`], [`first_pfn_map`]). A private PFN mapping is
    /// `VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP`, with its own
    /// `dont_copy`. Splits and moves keep them; `/proc/<pid>/smaps` shows
    /// them ([`proc_mappings_snapshot`]).
    vm_flags: narf_filesystem::MmapVmFlags,
    /// The `madvise` bits of a `no_split` row's VMA (`VM_SEQ_READ`,
    /// `VM_RAND_READ`, `VM_HUGEPAGE`, `VM_NOHUGEPAGE`): whether advice for
    /// part of it would change its flags, and so split it
    /// ([`madvise_unsplittable`]). Kept only for `no_split` rows, which are
    /// only ever advised whole.
    madvise: u8,
}

/// The file identity Linux's `show_map_vma` prints for a VMA with a
/// `vm_file`: `inode->i_sb->s_dev` (Linux `st_dev` encoding), `i_ino`, and
/// the open path. Captured once at `mmap` — a file's identity never changes
/// and its pathname is the one the mapping's open used.
pub(crate) struct MappingProvenance {
    pub(crate) device: u64,
    pub(crate) inode: u64,
    /// Host-absolute path the mapped fd was opened on; `None` when the fd
    /// has no recorded path (memfd, anonymous inodes).
    pub(crate) pathname: Option<alloc::string::String>,
    /// The mapped descriptor is open for writing (Linux `VM_MAYWRITE` on a
    /// shared mapping): stores through this mapping can dirty the file, so
    /// its open is one writeback can write through.
    pub(crate) writable: bool,
    /// The reference `vma->vm_file`'s `f_path.mnt` holds on the mount the
    /// mapped descriptor was opened through. Shared by every split, move and
    /// fork copy of the mapping, so a lazily detached filesystem with a
    /// mapping left is not synced and torn down until the last one goes.
    /// Held for its drop.
    pub(crate) _mount: Option<Arc<narf_filesystem::SuperActive>>,
    /// The open file, for the rows of the mapping to hold.
    pub(crate) file: Option<Weak<OpenFileDescription>>,
}

/// One mmap owner's file identity and smaps attributes. The rows retain the
/// order and disjoint ranges of the address space's owner table.
pub(crate) struct ProcMapping {
    pub(crate) base: u64,
    pub(crate) len: u64,
    pub(crate) file_offset: u64,
    pub(crate) provenance: Option<Arc<MappingProvenance>>,
    pub(crate) vm_flags: narf_filesystem::MmapVmFlags,
    pub(crate) madvise: u8,
    pub(crate) ops: Arc<dyn FileOps>,
}

/// `shmem_swap_usage`: how many pages of the file of `ops`, which `region` maps from `offset`
/// on, are in swap. Nothing if that is no shared memory. For a private mapping that can be
/// written, only where it has no page of its own (`smaps_pte_hole`).
pub(crate) fn shmem_swap_usage(
    space: &AddressSpace,
    region: &narf_memory::RegionMetadata,
    ops: &dyn FileOps,
    offset: u64,
) -> u64 {
    use narf_memory::PageView;

    if !ops.is_shmem() || region.len == 0 {
        return 0;
    }
    let first = offset >> 12;
    let pages = region.len.div_ceil(4096);
    let swapped = |first: u64, last: u64| {
        ops.cachestat_range(first, last)
            .map_or(0, |found| found.nr_evicted)
    };
    let all = swapped(first, first.saturating_add(pages - 1));
    if all == 0
        || region.perms.contains(RegionPerms::SHARED)
        || !region.perms.contains(RegionPerms::WRITE)
    {
        return all;
    }
    let mut views = [PageView::default(); 64];
    let mut sum = 0;
    for done in (0..pages).step_by(views.len()) {
        let views = &mut views[..(pages - done).min(64) as usize];
        space.page_views(VirtAddr::new(region.base.as_u64() + done * 4096), views);
        for (index, view) in (first + done..).zip(views.iter()) {
            if view.flags & (PageView::PRESENT | PageView::SWAPPED) == 0 {
                sum += swapped(index, index);
            }
        }
    }
    sum
}

/// `__mincore_unmapped_range` for shared memory: set the byte in `out`, which has one for each
/// page from `start` on, of those pages that are in memory though `space` has not mapped them.
/// Who could not write to the file is told that all are (`can_do_mincore`).
pub(crate) fn add_resident_shmem(space: &AddressSpace, start: u64, out: &mut [u8]) {
    let end = start.saturating_add(out.len() as u64 * 4096);
    for region in space.regions_metadata_snapshot() {
        let segment = region.perms.contains(RegionPerms::SYSV_SHM);
        let base = region.base.as_u64();
        let pages = base.max(start)..end.min(base.saturating_add(region.len));
        if pages.is_empty() || !segment && !region.perms.contains(RegionPerms::SHMEM) {
            continue;
        }
        let owns = || {
            shared_file_at(space.identity(), base)
                .is_some_and(|(ops, _)| ops.owners().0 == crate::handlers::current_fs_ids().0)
                || crate::handlers::capable(crate::handlers::CAP_FOWNER)
        };
        let told = region.perms.may(RegionPerms::WRITE) || owns();
        for va in pages.step_by(4096) {
            let slot = &mut out[((va - start) >> 12) as usize];
            if !told {
                *slot = 1;
            }
            if *slot != 0 {
                continue;
            }
            let resident = if segment {
                crate::handlers::shm_usage(space.identity(), va, 1).0
            } else {
                shared_file_at(space.identity(), va)
                    .and_then(|(ops, offset)| ops.cachestat_range(offset >> 12, offset >> 12))
                    .map_or(0, |found| found.nr_cache)
            };
            *slot = u8::from(resident != 0);
        }
    }
}

/// How far into `region` of `space` the shared memory that it maps has pages in swap, in
/// bytes.
pub(crate) fn swapped_shmem_len(space: &AddressSpace, region: &narf_memory::Region) -> u64 {
    let pages = region.len >> 12;
    let base = region.base.as_u64();
    let segment = region.perms.contains(RegionPerms::SYSV_SHM);
    if pages == 0 || !segment && !region.perms.contains(RegionPerms::SHMEM) {
        return 0;
    }
    let file = shared_file_at(space.identity(), base);
    let from = |page: u64| {
        if segment {
            let va = base + page * 4096;
            return crate::handlers::shm_usage(space.identity(), va, pages - page).1 != 0;
        }
        file.as_ref().is_some_and(|(ops, offset)| {
            let first = offset >> 12;
            ops.cachestat_range(first + page, first + pages - 1)
                .is_some_and(|found| found.nr_evicted != 0)
        })
    };
    // The last such page, by halves.
    let (mut below, mut above) = (0, pages);
    while below < above {
        let middle = below + (above - below) / 2;
        if from(middle) {
            below = middle + 1;
        } else {
            above = middle;
        }
    }
    below * 4096
}

/// Fault in the page of shared memory at `va` of `space` if it is in swap, for a core dump
/// (`get_dump_page`). Whether it was.
pub(crate) fn fault_swapped_shmem(space: &AddressSpace, va: u64) -> bool {
    let in_swap = match shared_file_at(space.identity(), va) {
        Some((ops, offset)) => {
            let index = offset >> 12;
            ops.is_shmem()
                && ops
                    .cachestat_range(index, index)
                    .is_some_and(|found| found.nr_evicted != 0)
        }
        None => crate::handlers::shm_usage(space.identity(), va, 1).1 != 0,
    };
    // SAFETY: the dumping task's own space, whose tables are live.
    in_swap && unsafe { space.demand_alloc_page(VirtAddr::new(va)) }.is_ok()
}

/// Copy both kinds of procfs metadata under the same owner-table lock. An
/// allocation failure on the fatal-diagnostic path leaves the backing unknown.
pub(crate) fn proc_mappings_snapshot(address_space_id: u64) -> Vec<ProcMapping> {
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return Vec::new();
    };
    let owners = bucket.lock();
    let mut snapshot = Vec::new();
    if snapshot.try_reserve_exact(owners.len()).is_err() {
        return Vec::new();
    }
    snapshot.extend(owners.iter().map(|owner| ProcMapping {
        base: owner.base,
        len: owner.len,
        file_offset: owner.file_offset,
        provenance: owner.provenance.clone(),
        vm_flags: owner.vm_flags,
        madvise: owner.madvise,
        ops: Arc::clone(&owner.ops),
    }));
    snapshot
}

/// [`proc_mappings_snapshot`] cut to the owners a bounded maps chunk
/// can consult: the row covering `lo` (a VMA split off it reports its
/// file offset from that row) plus every row starting before `hi`.
/// Owners are base-sorted and disjoint, so this is two binary
/// searches and a copy of the overlapping rows — a chunked maps read
/// must not clone the whole owner table (an `Arc` bump per row) for
/// every chunk it renders.
pub(crate) fn proc_mappings_snapshot_range(
    address_space_id: u64,
    lo: u64,
    hi: u64,
) -> Vec<ProcMapping> {
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return Vec::new();
    };
    let owners = bucket.lock();
    let mut start = owners.partition_point(|owner| owner.base <= lo);
    if start > 0 {
        let predecessor = &owners[start - 1];
        if lo < predecessor.base.saturating_add(predecessor.len) {
            start -= 1;
        }
    }
    let end = owners.partition_point(|owner| owner.base < hi).max(start);
    let rows = &owners[start..end];
    let mut snapshot = Vec::new();
    if snapshot.try_reserve_exact(rows.len()).is_err() {
        return Vec::new();
    }
    snapshot.extend(rows.iter().map(|owner| ProcMapping {
        base: owner.base,
        len: owner.len,
        file_offset: owner.file_offset,
        provenance: owner.provenance.clone(),
        vm_flags: owner.vm_flags,
        madvise: owner.madvise,
        ops: Arc::clone(&owner.ops),
    }));
    snapshot
}

/// The driver `vm_flags` of the owner row covering `va`; none without one.
pub(crate) fn vm_flags_at(address_space_id: u64, va: u64) -> narf_filesystem::MmapVmFlags {
    existing_mapping_owners(address_space_id)
        .and_then(|bucket| find_owner(&bucket.lock(), va).map(|mapping| mapping.vm_flags))
        .unwrap_or_default()
}

/// Whether `get_user_pages` refuses the page at `va`: an owner row with
/// `VM_IO | VM_PFNMAP` (`mm/gup.c::check_vma_flags`, `-EFAULT`).
pub(crate) fn gup_refused_at(address_space_id: u64, va: u64) -> bool {
    vm_flags_at(address_space_id, va).refuses_gup()
}

/// The first address of `[start, end)` an owner row covers whose VMA
/// `select` picks by its `vm_flags`: where a VMA walk (`madvise_walk_vmas`,
/// `__get_user_pages`) meets the first VMA that refuses it.
pub(crate) fn first_pfn_map(
    address_space_id: u64,
    start: u64,
    end: u64,
    select: impl Fn(&narf_filesystem::MmapVmFlags) -> bool,
) -> Option<u64> {
    let bucket = existing_mapping_owners(address_space_id)?;
    let owners = bucket.lock();
    owners
        .iter()
        .filter(|mapping| mapping.base < end && start < mapping.base.saturating_add(mapping.len))
        .find(|mapping| select(&mapping.vm_flags))
        .map(|mapping| mapping.base.max(start))
}

type MappingOwners = Arc<MappingOwnerTable>;

/// The rows of one address space.
struct MappingOwnerRows {
    mapped: Vec<MappingOwner>,
    /// What an operation took out of [`Self::mapped`], with the task that runs it,
    /// until it calls [`release_retired`].
    retired: Vec<(u64, MappingOwner)>,
}

struct MappingOwnerTable {
    rows: IrqSafeSpinLock<MappingOwnerRows>,
    futex_view: futex_index::View,
    /// See [`with_unsplittable_lock`]. Taken before the VMA transaction.
    unsplittable: IrqSafeSpinLock<()>,
    /// Some row has, or had, a [`MappingOwner::file`]. Set under the lock of the
    /// rows.
    has_files: AtomicBool,
    /// Some row has, or had, a [`MappingOwner::lifetime`]. Set as `has_files` is.
    has_lifetimes: AtomicBool,
}

impl MappingOwnerTable {
    fn new() -> Self {
        Self {
            rows: IrqSafeSpinLock::new(MappingOwnerRows {
                mapped: Vec::new(),
                retired: Vec::new(),
            }),
            futex_view: futex_index::View::new(),
            unsplittable: IrqSafeSpinLock::new(()),
            has_files: AtomicBool::new(false),
            has_lifetimes: AtomicBool::new(false),
        }
    }

    fn lock(&self) -> MappingOwnerGuard<'_> {
        MappingOwnerGuard {
            rows: self.rows.lock(),
            view: &self.futex_view,
        }
    }

    /// Invalidate before a VMA transaction can publish memory-side changes,
    /// even when the owner rows themselves are only updated after its callback.
    fn lock_mut(&self) -> MappingOwnerGuard<'_> {
        let guard = self.lock();
        self.futex_view.invalidate();
        guard
    }

    /// Let go of every row that an operation took out, whoever runs it. For the end
    /// of the address space.
    fn close_retired(&self) {
        let retired = core::mem::take(&mut self.rows.lock().retired);
        RETIRED_ROWS.fetch_sub(retired.len() as u64, Ordering::Release);
        drop(retired);
    }
}

struct MappingOwnerGuard<'a> {
    rows: IrqSafeSpinLockGuard<'a, MappingOwnerRows>,
    view: &'a futex_index::View,
}

/// How many rows of the whole system wait for [`release_retired`].
static RETIRED_ROWS: AtomicU64 = AtomicU64::new(0);

/// `remove_vma` for what the calling task's last operation on the address space
/// took out: close the mappings and put their files. The operation calls this
/// once it holds no lock any more, before it returns to its caller, who then
/// finds a perf ring detached and its pages given back. Rows still there when
/// the address space goes, go with it.
///
/// What a row holds goes with it: a driver's buffer, a perf ring with all its
/// pages, and the open file. The last use of an open file closes it and lets go of
/// its object. That tells who watches it, gives back its locks, looks through all
/// open files if the file was removed, and runs the `Drop` of a driver, a socket or a
/// filesystem's inode, which take locks of their own. Linux does this under
/// `mmap_lock`, which may sleep and leaves interrupts on, or at the end of the system
/// call. The locks of an address space here do neither, so the rows are only set
/// aside under them.
pub(crate) fn release_retired(address_space_id: u64) {
    if RETIRED_ROWS.load(Ordering::Acquire) == 0 {
        return;
    }
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return;
    };
    let task = crate::handlers::current_task_id();
    let mine: Vec<(u64, MappingOwner)> = {
        let mut rows = bucket.rows.lock();
        if !rows.retired.iter().any(|(owner, _)| *owner == task) {
            return;
        }
        let (mine, others) = core::mem::take(&mut rows.retired)
            .into_iter()
            .partition(|(owner, _)| *owner == task);
        rows.retired = others;
        mine
    };
    RETIRED_ROWS.fetch_sub(mine.len() as u64, Ordering::Release);
    // vm_ops->close waits (FUSE writeback) before munmap returns, once
    // per file however many of its mappings went.
    let mut waited: Vec<usize> = Vec::new();
    for (_, owner) in &mine {
        let identity = owner.ops.mmap_backing_identity();
        if waited.contains(&identity) {
            continue;
        }
        waited.push(identity);
        if let Some(close) = owner.ops.mmap_closed() {
            let _ = crate::handlers::poll_blocking(close);
        }
    }
    drop(mine);
}

/// [`release_retired`] for the address space it names when it goes. Declared
/// ahead of an operation's guards, it goes after them.
pub(crate) struct CloseRetired(pub(crate) u64);

impl Drop for CloseRetired {
    fn drop(&mut self) {
        release_retired(self.0);
    }
}

impl MappingOwnerRows {
    /// The rows that are mapped, and where one that is taken out goes
    /// ([`RetiredRows::push`]).
    fn split(&mut self) -> (&mut Vec<MappingOwner>, RetiredRows<'_>) {
        let retired = RetiredRows {
            rows: &mut self.retired,
            task: crate::handlers::current_task_id(),
        };
        (&mut self.mapped, retired)
    }
}

/// Where an operation of `task` puts the rows that it takes out under the locks.
struct RetiredRows<'a> {
    rows: &'a mut Vec<(u64, MappingOwner)>,
    task: u64,
}

impl RetiredRows<'_> {
    /// Keep `row`, which is mapped no more, for [`release_retired`].
    fn push(&mut self, row: MappingOwner) {
        RETIRED_ROWS.fetch_add(1, Ordering::Release);
        self.rows.push((self.task, row));
    }
}

impl MappingOwnerGuard<'_> {
    /// Have room to set aside every row of `ranges`, a base and a length each, so that
    /// taking them out cannot fail once memory has changed.
    fn reserve_retired(&mut self, ranges: &[(u64, u64)]) -> Result<(), AddressSpaceError> {
        let (mapped, retired) = self.rows.split();
        let rows = ranges.iter().fold(0, |rows, &(base, len)| {
            let end = base.saturating_add(len);
            let from = mapped.partition_point(|row| row.base.saturating_add(row.len) <= base);
            let to = mapped.partition_point(|row| row.base < end);
            rows + to.saturating_sub(from)
        });
        retired
            .rows
            .try_reserve(rows)
            .map_err(|_| AddressSpaceError::AllocationFailed)
    }
}

impl core::ops::Deref for MappingOwnerGuard<'_> {
    type Target = Vec<MappingOwner>;
    fn deref(&self) -> &Self::Target {
        &self.rows.mapped
    }
}

impl core::ops::DerefMut for MappingOwnerGuard<'_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        // Every structural mutation passes this boundary, including whole-Vec
        // replacement. Read-only owner queries leave a published view intact.
        self.view.invalidate();
        &mut self.rows.mapped
    }
}

/// The top-level index is sharded by address-space incarnation. Publication
/// and faults then serialize only on that address space's payload lock; an
/// unrelated process normally neither shares the index lock nor its cache
/// line. Fork snapshots and drops one source bucket before resolving the
/// destination, so no operation holds two shards at once.
const MAPPING_OWNER_SHARDS: usize = 64;

#[repr(align(64))]
struct MappingOwnerShard {
    buckets: IrqSafeSpinLock<BTreeMap<u64, MappingOwners>>,
    futex_owners: futex_index::Owners,
}

impl MappingOwnerShard {
    const fn new() -> Self {
        Self {
            buckets: IrqSafeSpinLock::new(BTreeMap::new()),
            futex_owners: futex_index::Owners::new(),
        }
    }
}

static MAPPING_OWNER_BUCKETS: [MappingOwnerShard; MAPPING_OWNER_SHARDS] =
    [const { MappingOwnerShard::new() }; MAPPING_OWNER_SHARDS];

#[inline]
fn mapping_owner_shard(address_space_id: u64) -> &'static MappingOwnerShard {
    &MAPPING_OWNER_BUCKETS[address_space_id as usize & (MAPPING_OWNER_SHARDS - 1)]
}

fn mapping_owners(address_space_id: u64) -> MappingOwners {
    if let Some(existing) = existing_mapping_owners(address_space_id) {
        return existing;
    }
    let candidate = Arc::new(MappingOwnerTable::new());
    let shard = mapping_owner_shard(address_space_id);
    let mut buckets = shard.buckets.lock();
    let owner = Arc::clone(buckets.entry(address_space_id).or_insert(candidate));
    shard.futex_owners.publish(&buckets);
    owner
}

fn existing_mapping_owners(address_space_id: u64) -> Option<MappingOwners> {
    mapping_owner_shard(address_space_id)
        .buckets
        .lock()
        .get(&address_space_id)
        .map(Arc::clone)
}

/// A bucket's rows are kept sorted by `base` and non-overlapping
/// (publication punches overlapping rows before inserting), so a point
/// lookup is a binary search, not a linear scan (#745). Every site that
/// adds rows to a bucket must preserve the order: single rows go through
/// [`insert_owner_sorted`], whole batches through
/// [`extend_owners_sorted`]; [`punch_locked`] rebuilds in order and
/// [`commit_prepared_punch_locked`] removes in place. A point belongs to
/// at most one row, so the binary search and the old linear `find`
/// return the identical unique answer.
fn find_owner(owners: &[MappingOwner], addr: u64) -> Option<&MappingOwner> {
    let index = owners.partition_point(|mapping| mapping.base <= addr);
    let mapping = owners.get(index.checked_sub(1)?)?;
    (addr < mapping.base.saturating_add(mapping.len)).then_some(mapping)
}

/// [`find_owner`] for the writeback-registration half of a fault, which
/// mutates the covering row's fallback table.
fn find_owner_mut(owners: &mut [MappingOwner], addr: u64) -> Option<&mut MappingOwner> {
    let index = owners.partition_point(|mapping| mapping.base <= addr);
    let mapping = owners.get_mut(index.checked_sub(1)?)?;
    (addr < mapping.base.saturating_add(mapping.len)).then_some(mapping)
}

/// Insert one row into a base-sorted bucket, keeping the order.
fn insert_owner_sorted(owners: &mut Vec<MappingOwner>, row: MappingOwner) {
    let index = owners.partition_point(|mapping| mapping.base < row.base);
    owners.insert(index, row);
}

/// Merge a base-sorted batch into a base-sorted bucket. The batch is a
/// contiguous partition of its range (relocated owners, aliases, a resize
/// replacement) and the rows it replaces were punched first, so a merge
/// keeps the order; a plain `extend` would append the batch after rows
/// whose bases are larger. Cold paths only (mremap, resize, alias).
fn extend_owners_sorted(owners: &mut Vec<MappingOwner>, batch: Vec<MappingOwner>) {
    let mut start = 0usize;
    for row in batch {
        let index = owners[start..].partition_point(|mapping| mapping.base < row.base) + start;
        owners.insert(index, row);
        start = index + 1;
    }
}

/// Resolve the `(object, file offset)` half of a shared futex key. The warm
/// RCU view needs neither owner lock nor a FileOps reference/callback. Cold,
/// invalidated, allocation-failed and IRQ lookups use the authoritative rows.
pub(crate) fn shared_futex_key_at(address_space_id: u64, va: u64) -> Option<SharedFutexKey> {
    if let Some(result) = mapping_owner_shard(address_space_id)
        .futex_owners
        .lookup(address_space_id, va)
    {
        return result;
    }
    let bucket = existing_mapping_owners(address_space_id)?;
    let owners = bucket.lock();
    let result = find_owner(&owners, va).and_then(|m| {
        Some(SharedFutexKey {
            identity: m.futex_identity?,
            offset: m.file_offset.checked_add(va - m.base)?,
        })
    });
    bucket.futex_view.prepare(&owners);
    result
}

/// The interleave position of the page at `va` in a mapping of a file
/// (`get_vma_policy`): its page offset in the file, which is the same in every
/// mapping of it, moved on by the inode number for tmpfs (`shmem_get_policy`).
/// `None` for private anonymous memory. Shared anonymous memory has no inode
/// number here, so it starts at 0.
pub(crate) fn interleave_position(address_space_id: u64, va: u64) -> Option<u64> {
    let bucket = existing_mapping_owners(address_space_id)?;
    let owners = bucket.lock();
    let mapping = find_owner(&owners, va)?;
    let page = mapping.file_offset.wrapping_add(va - mapping.base) >> 12;
    let inode = match &mapping.provenance {
        Some(file) if mapping.ops.is_shmem() => file.inode,
        _ => 0,
    };
    Some(inode.wrapping_add(page))
}

/// The policy that `ops` has of its own for its page `index`, and the page's
/// interleave position, for a mapping of the file that is not there yet
/// ([`shared_policy_at`], [`interleave_position`]).
pub(crate) fn file_page_policy(
    ops: &Arc<dyn FileOps>,
    index: u64,
) -> (Option<narf_memory::RangePolicy>, u64) {
    let mut policy = None;
    let _ = ops.with_shared_policy(&mut |shared| policy = shared.at(index));
    let inode = if ops.is_shmem() { ops.ino() } else { 0 };
    (policy, inode.wrapping_add(index))
}

/// The policy at `va` of a mapping whose policies belong to its file
/// (`shmem_get_policy`): `Some(None)` when the file has none for the page,
/// `None` when a policy there belongs to the mapping.
pub(crate) fn shared_policy_at(
    address_space_id: u64,
    va: u64,
) -> Option<Option<narf_memory::RangePolicy>> {
    let bucket = existing_mapping_owners(address_space_id)?;
    let owners = bucket.lock();
    let mapping = find_owner(&owners, va)?;
    let index = mapping.file_offset.wrapping_add(va - mapping.base) >> 12;
    let mut policy = None;
    let shared = mapping
        .ops
        .with_shared_policy(&mut |shared| policy = shared.at(index));
    shared.then_some(policy)
}

/// What keeps the policies of its pages itself.
enum PolicyKeeper {
    File(Arc<dyn FileOps>),
    /// A System V segment, by its handle.
    Segment(u64),
}

/// The pages `[first, last)` of a file that keeps its own policies, and where
/// they are mapped.
pub(crate) struct PolicyFile {
    keeper: PolicyKeeper,
    base: u64,
    first: u64,
    last: u64,
}

/// The files mapped in `[start, end)` that keep their own policies, segments among
/// them, in address order, for [`set_shared_policy`]. The error is no memory for the list.
pub(crate) fn shared_policy_files(
    address_space_id: u64,
    start: u64,
    end: u64,
) -> Result<Vec<PolicyFile>, narf_memory::SharedPolicyFull> {
    let mut files = Vec::new();
    let segments = crate::handlers::shm_policy_ranges(address_space_id, start, end)?;
    files
        .try_reserve(segments.len())
        .map_err(|_| narf_memory::SharedPolicyFull)?;
    files.extend(
        (segments.into_iter()).map(|(handle, base, first, last)| PolicyFile {
            keeper: PolicyKeeper::Segment(handle),
            base,
            first,
            last,
        }),
    );
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        files.sort_unstable_by_key(|file| file.base);
        return Ok(files);
    };
    let owners = bucket.lock();
    let from = owners.partition_point(|m| m.base.saturating_add(m.len) <= start);
    for m in owners[from..].iter().take_while(|m| m.base < end) {
        if !m.ops.with_shared_policy(&mut |_| {}) {
            continue;
        }
        files
            .try_reserve(1)
            .map_err(|_| narf_memory::SharedPolicyFull)?;
        let base = m.base.max(start);
        let to = m.base.saturating_add(m.len).min(end);
        let first = m.file_offset.wrapping_add(base - m.base) >> 12;
        files.push(PolicyFile {
            keeper: PolicyKeeper::File(Arc::clone(&m.ops)),
            base,
            first,
            last: first.saturating_add(to.saturating_sub(base) >> 12),
        });
    }
    drop(owners);
    files.sort_unstable_by_key(|file| file.base);
    Ok(files)
}

/// Give those pages of `files` the policy `policy` (`shmem_set_policy`). A file
/// that has no room for another policy ends it: the error is the address of its
/// mapping, and the ones before it are done. Call it with no lock held: a file
/// with many policies has them all copied.
pub(crate) fn set_shared_policy(
    files: &[PolicyFile],
    policy: Option<narf_memory::RangePolicy>,
) -> Result<(), u64> {
    for file in files {
        let mut done = Ok(());
        let set = &mut |shared: &narf_memory::SharedPolicy| {
            done = shared.set(file.first, file.last, policy);
        };
        match &file.keeper {
            PolicyKeeper::File(ops) => ops.with_shared_policy(set),
            PolicyKeeper::Segment(handle) => crate::handlers::with_shm_policy(*handle, set),
        };
        done.map_err(|narf_memory::SharedPolicyFull| file.base)?;
    }
    Ok(())
}

/// The file that a shared mapping has at `va`, and the offset in it.
pub(crate) fn shared_file_at(address_space_id: u64, va: u64) -> Option<(Arc<dyn FileOps>, u64)> {
    let bucket = existing_mapping_owners(address_space_id)?;
    let owners = bucket.lock();
    let mapping = find_owner(&owners, va).filter(|m| !m.private_copy && m.pfn.is_none())?;
    Some((
        Arc::clone(&mapping.ops),
        mapping.file_offset.checked_add(va - mapping.base)?,
    ))
}

/// `mmput` by the last user of an address space: its mappings keep no file open any
/// more. What else belongs to it stays until the last reference to it is gone,
/// which may be long after the parent of a process has seen its exit.
pub(crate) fn release_files(address_space_id: u64) {
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return;
    };
    bucket.close_retired();
    if !bucket.has_files.swap(false, Ordering::AcqRel) {
        return;
    }
    // A few rows at a time, as their lock keeps interrupts out. Nobody changes them
    // any more.
    const ROWS: usize = 64;
    let mut from = 0;
    loop {
        let mut files = [const { None::<Description> }; ROWS];
        {
            let mut owners = bucket.lock();
            let Some(rows) = owners.get_mut(from..).filter(|rows| !rows.is_empty()) else {
                return;
            };
            for (owner, file) in rows.iter_mut().zip(&mut files) {
                *file = owner.file.take();
            }
        }
        // Without the lock: the last user of a file closes it.
        drop(files);
        from += ROWS;
    }
}

/// Whether the address space maps something a driver gives out and takes back
/// (a perf ring, which stays charged to its user while it is mapped), or did.
/// Its last user then tears it down itself, as Linux's `mmput` does, and does
/// not leave that to a worker.
pub(crate) fn closes_promptly(address_space_id: u64) -> bool {
    existing_mapping_owners(address_space_id)
        .is_some_and(|bucket| bucket.has_lifetimes.load(Ordering::Acquire))
}

/// `exit_mmap`'s `remove_vma` for every mapping left, and the end of what else is
/// kept for the address space. Runs once nothing is mapped in it any more, and
/// again with its last reference, which finds nothing unless the first could not
/// run.
pub(crate) fn drop_address_space(address_space_id: u64) {
    // Nothing is written here. This runs wherever the last reference to an
    // address space happens to drop — for `exit`, a SIGKILL and the old
    // image of an `execve` that is the executor thread, with no current
    // task and the next task's slot already taken off the run queue. A
    // write from here polled the filesystem with nothing to park on, so
    // the CPU spun until every dirty page of every file the space mapped
    // had been written, and the task it was about to run waited with it.
    //
    // Linux `exit_mmap` → `unmap_vmas` writes nothing either: the dirty
    // folios stay in their inode's page cache for the flusher. Here the
    // unmap has already handed each dirty page to its file's cache entry
    // (`release_shared_file_page`), and the writeback task commits them.
    writeback::torn_down();
    // Drop the bucket (and therefore FileOps/MmapLifetime references) after
    // releasing the global index: destructors may allocate or take arbitrary
    // filesystem locks.
    let retired = {
        let shard = mapping_owner_shard(address_space_id);
        let mut buckets = shard.buckets.lock();
        let retired = buckets.remove(&address_space_id);
        if retired.is_some() {
            shard.futex_owners.publish(&buckets);
        }
        retired
    };
    if let Some(retired) = &retired {
        retired.close_retired();
    }
    drop(retired);
    // The space's recorded batches die with it (#737 step 2).
    drop_advice_records(address_space_id);
    // A fork child dropped before `finish_fork_address_space` ran.
    let _ = FORK_DONT_COPY.lock().remove(&address_space_id);
}

/// Publish a memory VMA and its external file owner as one transaction.
///
/// The caller holds the address space's VMA transaction (and, for SHARED
/// mappings, memory's shared-mapping transaction). Keeping this address
/// space's owner bucket locked across `publish` means a peer fault may observe the new VMA but
/// cannot conclude that it has no file owner before registration completes.
/// `finish` may materialize the receipt; on failure it must roll the memory
/// mapping back before returning, after which this helper removes the owner.
pub(crate) struct MappingOwnerRegistration {
    pub(crate) base: u64,
    pub(crate) len: u64,
    pub(crate) file_offset: u64,
    pub(crate) ops: Arc<dyn FileOps>,
    /// Captured outside the VMA/shared-mapping transaction; None for private
    /// and PFN mappings. Publication must not invoke filesystem metadata hooks.
    pub(crate) futex_identity: Option<SharedFutexIdentity>,
    pub(crate) lifetime: Option<Arc<dyn MmapLifetime>>,
    pub(crate) writeback_phys: Option<Vec<PhysAddr>>,
    pub(crate) private_copy: bool,
    pub(crate) replace: bool,
    /// See [`MappingOwner::zero_from`]. Only the ELF loader sets it.
    pub(crate) zero_from: Option<u64>,
    /// See [`MappingOwner::provenance`]. Set by `mmap(2)`.
    pub(crate) provenance: Option<Arc<MappingProvenance>>,
    /// See [`MappingOwner::vm_flags`]. A private PFN mapping's are set from
    /// its `PrivatePfnMap` here.
    pub(crate) vm_flags: narf_filesystem::MmapVmFlags,
}

pub(crate) fn publish_current_mapping(
    address_space_id: u64,
    registration: MappingOwnerRegistration,
    publish: impl FnOnce() -> Result<MappingReceipt, AddressSpaceError>,
    finish: impl FnOnce(MappingReceipt) -> Result<(), AddressSpaceError>,
) -> Result<MappingReceipt, AddressSpaceError> {
    publish_mapping_owner(address_space_id, registration, None, publish, finish)
}

/// [`publish_current_mapping`] for a read-only private PFN VMA. The owner row
/// carries `pfn` through splits and moves, with `remap_pfn_range`'s
/// `VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP` and `pfn`'s
/// `VM_DONTCOPY`.
pub(crate) fn publish_current_pfn_mapping(
    address_space_id: u64,
    registration: MappingOwnerRegistration,
    pfn: narf_filesystem::PrivatePfnMap,
    publish: impl FnOnce() -> Result<MappingReceipt, AddressSpaceError>,
    finish: impl FnOnce(MappingReceipt) -> Result<(), AddressSpaceError>,
) -> Result<MappingReceipt, AddressSpaceError> {
    publish_mapping_owner(address_space_id, registration, Some(pfn), publish, finish)
}

fn publish_mapping_owner(
    address_space_id: u64,
    registration: MappingOwnerRegistration,
    pfn: Option<narf_filesystem::PrivatePfnMap>,
    publish: impl FnOnce() -> Result<MappingReceipt, AddressSpaceError>,
    finish: impl FnOnce(MappingReceipt) -> Result<(), AddressSpaceError>,
) -> Result<MappingReceipt, AddressSpaceError> {
    let MappingOwnerRegistration {
        base,
        len,
        file_offset,
        ops,
        futex_identity,
        lifetime,
        writeback_phys,
        private_copy,
        replace,
        zero_from,
        provenance,
        mut vm_flags,
    } = registration;
    if let Some(pfn) = pfn {
        // remap_pfn_range: `VM_IO | VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP`.
        vm_flags.dont_copy |= pfn.dont_copy;
        vm_flags.dont_dump = true;
        vm_flags.dont_expand = true;
        vm_flags.io = true;
        vm_flags.pfn_map = true;
    }
    vm_flags.own_address = ops.chooses_mmap_address();
    // Enrolled before the VMA is published: a truncate of this file that
    // runs from here on finds this address space and waits for the
    // publication instead of missing the mapping. Dropped again if the
    // publication fails.
    debug_assert!(private_copy || pfn.is_some() || futex_identity.is_some());
    let futex_identity = futex_identity.filter(|_| !private_copy && pfn.is_none());
    let file = (provenance.as_ref())
        .and_then(|provenance| provenance.file.as_ref())
        .and_then(Weak::upgrade);
    let mapper = FileMapper::new(ops.as_ref(), address_space_id);
    let owner_bucket = mapping_owners(address_space_id);
    let mut owners = owner_bucket.lock_mut();
    let receipt = publish()?;
    if replace {
        punch_locked(&mut owners, base, len);
    }
    if file.is_some() {
        owner_bucket.has_files.store(true, Ordering::Release);
    }
    if lifetime.is_some() {
        owner_bucket.has_lifetimes.store(true, Ordering::Release);
    }
    insert_owner_sorted(
        &mut owners,
        MappingOwner {
            mapper,
            base,
            len,
            file_offset,
            ops,
            futex_identity,
            lifetime,
            private_copy,
            writeback: writeback_phys.map(|phys| FileWriteback {
                offset: file_offset,
                phys,
            }),
            zero_from,
            file,
            provenance,
            pfn,
            vm_flags,
            madvise: 0,
        },
    );
    // Publication and owner registration are now atomic with respect to
    // faults. Release the IRQ-safe global table before PTE materialization,
    // which may walk many pages and must not serialize unrelated processes.
    drop(owners);
    if let Err(error) = finish(receipt) {
        punch_locked(&mut owner_bucket.lock_mut(), base, len);
        return Err(error);
    }
    if replace {
        // The range's previous mappings were retired by this
        // publication; batches recorded against them are stale (#737
        // step 2).
        scrub_advice_range(address_space_id, base, len);
    }
    Ok(receipt)
}

/// Publish a VMA which has no new file owner while atomically retiring any
/// file owners covered by a successful `MAP_FIXED` replacement.
pub(crate) fn publish_current_unowned_mapping<T: Copy>(
    address_space_id: u64,
    base: u64,
    len: u64,
    replace: bool,
    publish: impl FnOnce() -> Result<T, AddressSpaceError>,
    finish: impl FnOnce(T) -> Result<(), AddressSpaceError>,
) -> Result<T, AddressSpaceError> {
    // Anonymous address spaces normally have no file mappings. The caller's
    // VMA transaction prevents a file-backed mapping from being published
    // while we classify this operation, so an absent bucket is a stable fact
    // for the duration of `publish`.
    let Some(owner_bucket) = existing_mapping_owners(address_space_id) else {
        let receipt = publish()?;
        finish(receipt)?;
        return Ok(receipt);
    };
    let mut owners = owner_bucket.lock_mut();
    if !replace {
        // A non-replacing unowned mapping cannot retire a file owner. Do not
        // hold an unrelated per-AS IRQ-safe lock across page-table work.
        drop(owners);
        let receipt = publish()?;
        finish(receipt)?;
        return Ok(receipt);
    }
    let end = base.checked_add(len).ok_or(AddressSpaceError::OutOfRange)?;
    if !owners.iter().any(|mapping| {
        mapping
            .base
            .checked_add(mapping.len)
            .is_some_and(|mapping_end| mapping_end > base && mapping.base < end)
    }) {
        // The existing bucket belongs to disjoint mappings. The VMA
        // transaction keeps that classification stable until publication.
        drop(owners);
        let receipt = publish()?;
        finish(receipt)?;
        return Ok(receipt);
    }
    let receipt = publish()?;
    punch_locked(&mut owners, base, len);
    drop(owners);
    finish(receipt)?;
    // The replaced range's batches described the retired owners
    // (#737 step 2).
    scrub_advice_range(address_space_id, base, len);
    Ok(receipt)
}

/// Run a transaction-held fixed mremap while blocking file-demand faults on
/// this address space's owner bucket. Memory reports whether Linux-style
/// target retirement occurred before a later failure; mirror the owner punch
/// on both success and that post-punch error path.
///
/// The caller must hold `AddressSpace::with_vma_transaction`, establishing the
/// same VMA -> owner order used by mmap publication.
pub(crate) fn publish_current_fixed_remap<T>(
    base: u64,
    len: u64,
    publish: impl FnOnce() -> Result<T, narf_memory::FixedRelocationError>,
) -> Result<T, narf_memory::FixedRelocationError> {
    let Some(address_space_id) = current_address_space_id() else {
        // Pure AddressSpace tests have no scheduler-owned current mm and
        // therefore cannot have file-owner rows to retire. The syscall path
        // always has an identity by construction.
        return publish();
    };
    publish_fixed_remap(address_space_id, base, len, publish)
}

fn publish_fixed_remap<T>(
    address_space_id: u64,
    base: u64,
    len: u64,
    publish: impl FnOnce() -> Result<T, narf_memory::FixedRelocationError>,
) -> Result<T, narf_memory::FixedRelocationError> {
    // Anonymous address spaces normally have no file mappings. Do not create
    // an empty global-registry bucket or hold an empty per-AS IRQ lock across
    // a potentially large relocation.
    let Some(owner_bucket) = existing_mapping_owners(address_space_id) else {
        return publish();
    };
    let mut owners = owner_bucket.lock_mut();
    let Some(end) = base.checked_add(len) else {
        return publish();
    };
    if !owners.iter().any(|mapping| {
        mapping
            .base
            .checked_add(mapping.len)
            .is_some_and(|mapping_end| mapping_end > base && mapping.base < end)
    }) {
        // VMA serialization prevents a new owner for this window from being
        // published after this check. Avoid holding an unrelated owner bucket
        // across page-table work.
        drop(owners);
        return publish();
    }
    let suffixes = prepare_punch_locked(&mut owners, base, len, 0).map_err(|error| {
        narf_memory::FixedRelocationError {
            error,
            target_punched: false,
            source_shrunk: false,
        }
    })?;
    let result = publish();
    if result.is_ok() || result.as_ref().is_err_and(|failure| failure.target_punched) {
        commit_prepared_punch_locked(&mut owners, base, len, suffixes);
        drop(owners);
        // The target range was retired or reshaped (#737 step 2).
        scrub_advice_range(address_space_id, base, len);
    }
    result
}

/// Publish a shared/file-backed mremap alias while keeping file-demand faults
/// serialized with destination-owner registration. `old_addr` names the first
/// byte of backing to clone; this works for both equal-length DONTUNMAP and the
/// legacy zero-old-length shared duplication (whose alias length is `len`).
///
/// A fixed operation prepares its target-owner punch in the same transaction.
/// Memory's typed outcome decides the commit: success publishes the alias and
/// retires the target; a post-punch failure retires only the target; an early
/// failure changes neither. The caller must hold the address-space VMA
/// transaction and, for SHARED mappings, the shared-mapping transaction.
#[allow(dead_code)] // Wired by the shared-mremap syscall change landing alongside this helper.
pub(crate) fn publish_current_owner_alias<T>(
    old_addr: u64,
    new_addr: u64,
    len: u64,
    fixed: bool,
    publish: impl FnOnce() -> Result<T, narf_memory::FixedRelocationError>,
) -> Result<T, narf_memory::FixedRelocationError> {
    let Some(address_space_id) = current_address_space_id() else {
        // Pure AddressSpace tests have no scheduler-owned current mm and hence
        // no file-owner rows. Keep that path identical to anonymous aliases.
        return publish();
    };
    publish_owner_alias(address_space_id, old_addr, new_addr, len, fixed, publish)
}

/// Publish an ordinary shared/file-backed mremap move. Unlike alias
/// publication, this retires the selected source owner interval and transfers
/// its file offset/lifetime to a possibly resized destination. A fixed move
/// can additionally commit target-only and target-plus-source-shrink states
/// when memory reports a late Linux-style failure.
///
/// The caller holds the address-space VMA and shared-mapping transactions.
#[allow(clippy::too_many_arguments)]
pub(crate) fn publish_current_owner_relocation<T>(
    old_addr: u64,
    old_len: u64,
    new_addr: u64,
    new_len: u64,
    fixed: bool,
    publish: impl FnOnce() -> Result<T, narf_memory::FixedRelocationError>,
) -> Result<T, narf_memory::FixedRelocationError> {
    let Some(address_space_id) = current_address_space_id() else {
        return publish();
    };
    publish_owner_relocation(
        address_space_id,
        old_addr,
        old_len,
        new_addr,
        new_len,
        fixed,
        publish,
    )
}

#[allow(clippy::too_many_arguments)]
fn publish_owner_relocation<T>(
    address_space_id: u64,
    old_addr: u64,
    old_len: u64,
    new_addr: u64,
    new_len: u64,
    fixed: bool,
    publish: impl FnOnce() -> Result<T, narf_memory::FixedRelocationError>,
) -> Result<T, narf_memory::FixedRelocationError> {
    let Some(owner_bucket) = existing_mapping_owners(address_space_id) else {
        return publish();
    };
    let mut owners = owner_bucket.lock_mut();
    let fail = |error| narf_memory::FixedRelocationError {
        error,
        target_punched: false,
        source_shrunk: false,
    };
    let destination =
        prepare_relocated_owners_locked(&owners, old_addr, old_len, new_addr, new_len)
            .map_err(fail)?;
    let source_owned = !destination.is_empty();
    let target_owned = fixed && owner_range_intersects(&owners, new_addr, new_len);
    if !source_owned && !target_owned {
        drop(owners);
        return publish();
    }

    let target_suffixes = if fixed {
        prepare_punch_suffixes_locked(&owners, new_addr, new_len).map_err(fail)?
    } else {
        Vec::new()
    };
    let source_suffixes = if source_owned {
        prepare_punch_suffixes_locked(&owners, old_addr, old_len).map_err(fail)?
    } else {
        Vec::new()
    };
    let shrink_suffixes = if source_owned && old_len > new_len {
        prepare_punch_suffixes_locked(
            &owners,
            old_addr
                .checked_add(new_len)
                .ok_or_else(|| fail(AddressSpaceError::OutOfRange))?,
            old_len - new_len,
        )
        .map_err(fail)?
    } else {
        Vec::new()
    };
    let success_growth = target_suffixes
        .len()
        .checked_add(source_suffixes.len())
        .and_then(|count| count.checked_add(destination.len()))
        .ok_or_else(|| fail(AddressSpaceError::AllocationFailed))?;
    let failed_growth = target_suffixes
        .len()
        .checked_add(shrink_suffixes.len())
        .ok_or_else(|| fail(AddressSpaceError::AllocationFailed))?;
    owners
        .try_reserve_exact(core::cmp::max(success_growth, failed_growth))
        .map_err(|_| fail(AddressSpaceError::AllocationFailed))?;
    owners
        .reserve_retired(&[(new_addr, new_len), (old_addr, old_len)])
        .map_err(fail)?;

    let result = publish();
    match &result {
        Ok(_) => {
            if fixed {
                commit_prepared_punch_locked(&mut owners, new_addr, new_len, target_suffixes);
            }
            if source_owned {
                commit_prepared_punch_locked(&mut owners, old_addr, old_len, source_suffixes);
                extend_owners_sorted(&mut owners, destination);
            }
            drop(owners);
            // The source range moved away and the fixed target was
            // replaced: batches recorded against either are stale
            // (#737 step 2).
            scrub_advice_range(address_space_id, old_addr, old_len);
            if fixed {
                scrub_advice_range(address_space_id, new_addr, new_len);
            }
        }
        Err(failure) if failure.target_punched => {
            commit_prepared_punch_locked(&mut owners, new_addr, new_len, target_suffixes);
            let shrunk = failure.source_shrunk && old_len > new_len && source_owned;
            if shrunk {
                commit_prepared_punch_locked(
                    &mut owners,
                    old_addr + new_len,
                    old_len - new_len,
                    shrink_suffixes,
                );
            }
            drop(owners);
            scrub_advice_range(address_space_id, new_addr, new_len);
            if shrunk {
                scrub_advice_range(address_space_id, old_addr + new_len, old_len - new_len);
            }
        }
        Err(_) => {}
    }
    result
}

/// Resize an ordinary shared file owner in place. The replacement owner rows
/// are fully cloned/reserved before memory grows; publication is therefore
/// failure-atomic and a FILE_DEMAND fault cannot observe the new tail before
/// its backing file row exists.
pub(crate) fn publish_current_owner_resize<T>(
    base: u64,
    old_len: u64,
    new_len: u64,
    publish: impl FnOnce() -> Result<T, AddressSpaceError>,
) -> Result<T, AddressSpaceError> {
    let Some(address_space_id) = current_address_space_id() else {
        return publish();
    };
    let Some(owner_bucket) = existing_mapping_owners(address_space_id) else {
        return publish();
    };
    let mut owners = owner_bucket.lock_mut();
    let replacement = prepare_relocated_owners_locked(&owners, base, old_len, base, new_len)?;
    if replacement.is_empty() {
        drop(owners);
        return publish();
    }
    let suffixes = prepare_punch_suffixes_locked(&owners, base, old_len)?;
    owners
        .try_reserve_exact(
            suffixes
                .len()
                .checked_add(replacement.len())
                .ok_or(AddressSpaceError::AllocationFailed)?,
        )
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
    owners.reserve_retired(&[(base, old_len)])?;
    let result = publish();
    if result.is_ok() {
        commit_prepared_punch_locked(&mut owners, base, old_len, suffixes);
        extend_owners_sorted(&mut owners, replacement);
        drop(owners);
        // The row's extent changed: a batch recorded against the old
        // extent is stale past the point the extents agree (#737
        // step 2).
        let keep = old_len.min(new_len);
        let span = old_len.max(new_len) - keep;
        if span != 0 {
            scrub_advice_range(address_space_id, base + keep, span);
        }
    }
    result
}

fn publish_owner_alias<T>(
    address_space_id: u64,
    old_addr: u64,
    new_addr: u64,
    len: u64,
    fixed: bool,
    publish: impl FnOnce() -> Result<T, narf_memory::FixedRelocationError>,
) -> Result<T, narf_memory::FixedRelocationError> {
    // An address space without file owners needs neither a new global bucket
    // nor an IRQ-disabled per-AS transaction for an anonymous shared alias.
    let Some(owner_bucket) = existing_mapping_owners(address_space_id) else {
        return publish();
    };
    let mut owners = owner_bucket.lock_mut();
    let fail = |error| narf_memory::FixedRelocationError {
        error,
        target_punched: false,
        source_shrunk: false,
    };
    let old_end = old_addr
        .checked_add(len)
        .ok_or_else(|| fail(AddressSpaceError::OutOfRange))?;
    let new_end = new_addr
        .checked_add(len)
        .ok_or_else(|| fail(AddressSpaceError::OutOfRange))?;
    let source_owned = owners.iter().any(|mapping| {
        mapping
            .base
            .checked_add(mapping.len)
            .is_some_and(|end| mapping.base < old_end && old_addr < end)
    });
    let target_owned = fixed
        && owners.iter().any(|mapping| {
            mapping
                .base
                .checked_add(mapping.len)
                .is_some_and(|end| mapping.base < new_end && new_addr < end)
        });
    if !source_owned && !target_owned {
        // The bucket belongs to unrelated mappings. The VMA transaction keeps
        // that classification stable while memory publishes the alias.
        drop(owners);
        return publish();
    }

    let aliases = prepare_aliases_locked(&owners, old_addr, new_addr, len).map_err(fail)?;
    let suffixes = if fixed {
        Some(prepare_punch_locked(&mut owners, new_addr, len, aliases.len()).map_err(fail)?)
    } else {
        owners
            .try_reserve_exact(aliases.len())
            .map_err(|_| fail(AddressSpaceError::AllocationFailed))?;
        None
    };

    let result = publish();
    match &result {
        Ok(_) => {
            if let Some(suffixes) = suffixes {
                commit_prepared_punch_locked(&mut owners, new_addr, len, suffixes);
            }
            extend_owners_sorted(&mut owners, aliases);
            drop(owners);
            if fixed {
                // The fixed target was retired and replaced (#737
                // step 2).
                scrub_advice_range(address_space_id, new_addr, len);
            }
        }
        Err(failure) if failure.target_punched => {
            if let Some(suffixes) = suffixes {
                commit_prepared_punch_locked(&mut owners, new_addr, len, suffixes);
            }
            drop(owners);
            // `aliases` drops without publication: memory did not establish a
            // destination VMA even though it destructively retired the target.
            scrub_advice_range(address_space_id, new_addr, len);
        }
        Err(_) => {
            // Every allocation was only a prepared clone; preserve source and
            // target owner rows when memory failed before target retirement.
        }
    }
    result
}

/// Publish a transaction-held unmap and retire overlapping file-owner rows
/// before the caller releases the VMA transaction.
pub(crate) fn publish_current_punch(
    address_space_id: u64,
    base: u64,
    len: u64,
    publish: impl FnOnce() -> Result<(), AddressSpaceError>,
) -> Result<(), AddressSpaceError> {
    let Some(owner_bucket) = existing_mapping_owners(address_space_id) else {
        return publish();
    };
    let mut owners = owner_bucket.lock_mut();
    let suffixes = prepare_punch_locked(&mut owners, base, len, 0)?;
    let result = publish();
    if result.is_ok() {
        commit_prepared_punch_locked(&mut owners, base, len, suffixes);
        drop(owners);
        // The punched range's mappings are gone or reshaped; recorded
        // batches over it must not survive in their old shape (#737
        // step 2).
        scrub_advice_range(address_space_id, base, len);
    }
    result
}

/// Drop only the window's recorded writeback frames from every overlapping
/// owner row, keeping each row's base, length and file offset — the owner
/// mirror of a memory-side zap that retained the VMA. Zeroing is the
/// "no fallback frame here" state every writeback consumer already
/// honours (flush skips zero entries; a later fault re-publishes the slot
/// through the ordinary demand path), so the row stays truthful about the
/// surviving mapping while forgetting the frames the zap just released.
/// Without this, msync would write back through a retired folio's frame
/// and a re-fault could adopt it as the mapping's backing again.
fn zap_owner_rows_locked(owners: &mut [MappingOwner], base: u64, len: u64) {
    let Some(end) = base.checked_add(len) else {
        return;
    };
    for mapping in owners.iter_mut() {
        let Some(mapping_end) = mapping.base.checked_add(mapping.len) else {
            continue;
        };
        if mapping_end <= base || mapping.base >= end {
            continue;
        }
        let Some(writeback) = mapping.writeback.as_mut() else {
            continue;
        };
        let first = ((base.max(mapping.base) - mapping.base) / 4096) as usize;
        let last =
            (((end.min(mapping_end) - mapping.base) / 4096) as usize).min(writeback.phys.len());
        for slot in writeback.phys.iter_mut().take(last).skip(first) {
            *slot = PhysAddr::new(0);
        }
    }
}

/// Publish a transaction-held truncate zap and mirror its outcome in the
/// file-owner rows before the caller releases the VMA transaction.
///
/// The memory zap reports which of its two shapes ran, because the owner
/// mirror differs: [`ZapOutcome::Retained`] keeps every row and drops only
/// the window's writeback entries ([`zap_owner_rows_locked`]);
/// [`ZapOutcome::RangeRemoved`] (the swap/huge fallback to the full punch)
/// retires rows exactly like [`publish_current_punch`]. The removal shape
/// needs its split suffixes prepared before memory becomes destructive —
/// the retention shape needs no allocation at all — so, like the punch,
/// preparation happens up front and the commit follows the outcome.
pub(crate) fn publish_current_zap(
    address_space_id: u64,
    base: u64,
    len: u64,
    publish: impl FnOnce() -> Result<ZapOutcome, AddressSpaceError>,
) -> Result<ZapOutcome, AddressSpaceError> {
    let Some(owner_bucket) = existing_mapping_owners(address_space_id) else {
        return publish();
    };
    let mut owners = owner_bucket.lock_mut();
    let suffixes = prepare_punch_locked(&mut owners, base, len, 0)?;
    let result = publish();
    match &result {
        Ok(ZapOutcome::Retained) => zap_owner_rows_locked(&mut owners, base, len),
        Ok(ZapOutcome::RangeRemoved) => {
            commit_prepared_punch_locked(&mut owners, base, len, suffixes)
        }
        Err(_) => {}
    }
    result
}

/// Physical file-cache pages for generic `MAP_SHARED` fallbacks. A filesystem
/// which cannot directly expose its own page-cache frames still needs one
/// backing page per `(file, file offset)`: otherwise two overlapping mappings
/// diverge and the last writeback can overwrite a newer change through the
/// other mapping. The file is `FileOps::mmap_backing_identity`, so a
/// filesystem whose opens are separate `FileOps` objects (btrfs) shares the
/// pages of one inode across every open and process.
struct SharedFilePage {
    /// Weak: the page does not keep its file alive. The file's
    /// [`writeback::CachedFile`] does, for as long as the file has a mapped
    /// or unwritten page, and this names that entry's open — so it upgrades
    /// exactly while writeback can still reach the page.
    ops: Weak<dyn FileOps>,
    /// `mmap_backing_identity` of the file this page caches.
    identity: SharedFileIdentity,
    offset: u64,
    phys: PhysAddr,
    mappings: usize,
    /// Mappers which selected this canonical page but have not yet either
    /// committed a VMA reference or aborted. Reclaim requires both counters
    /// to reach zero.
    pending: usize,
    /// `Some` opts this page into bounded retention after its final unmap.
    /// It must still match `FileOps::mmap_cache_generation` before reuse.
    cache_generation: Option<u64>,
    /// Writeback batches that hold this page (Linux `PG_writeback`): its
    /// frame is being read or its bytes are on their way to the file. A
    /// pinned page is never freed — see [`SharedFilePages::retire_phys`].
    wb_pins: usize,
    /// [`writeback::write_stamp`] value of the last batch that wrote this
    /// page. A `write(2)` that began before it cannot know which of the two
    /// reached the file last — see [`note_file_written`].
    wb_seq: u64,
    /// A `write(2)` or an invalidation changed the page while a batch held
    /// it, so the batch's image is not the page's any more.
    redirtied: bool,
    /// Unmapped and holding bytes the file does not: listed in
    /// [`SharedFilePages::idle_dirty`]. No mapping can change such a page, so
    /// the flag is exact, and it is what stops an idle page from being
    /// evicted or replaced before writeback has committed it.
    idle_dirty: bool,
    /// Set when background writeback first finds this mapped page dirty:
    /// when it becomes due (`dirty_expire_centisecs` later).
    write_due: Option<narf_time::Deadline>,
    /// Consecutive writeback passes that found this unmapped page's unwritten
    /// bytes lying past the file's EOF.
    past_eof_passes: u8,
    /// The page holds bytes its file does not (Linux `PG_dirty`). Set by the
    /// write-notify fault — a writable shared mapping's PTE for a clean page
    /// is read-only, so the first store faults and lands here — and by a
    /// `write(2)` that a writeback batch may have overtaken. Cleared by
    /// writeback, after which every mapping's PTE is read-only again. Nothing
    /// compares page contents.
    dirty: bool,
    /// Unmapped, known clean, kept for reuse: listed in
    /// [`SharedFilePages::idle_clean`].
    idle_clean: bool,
    /// As what the page is in the counters of its node ([`Self::count`]).
    counted: narf_memory::vmstat::FilePageUse,
}

impl SharedFilePage {
    /// Bring the counters of the page's node (`nr_mapped`, `nr_dirty`, `nr_writeback`) up
    /// to what the page is now. Call it after each change of that. A page that a batch
    /// holds and that is not dirty any more is being written.
    fn count(&mut self) {
        let dirty = self.dirty || (self.idle_dirty && self.wb_pins == 0);
        self.count_as(narf_memory::vmstat::FilePageUse {
            mapped: self.mappings != 0,
            dirty,
            writeback: self.wb_pins != 0 && !dirty,
        });
    }

    fn count_as(&mut self, now: narf_memory::vmstat::FilePageUse) {
        if now != self.counted {
            narf_memory::vmstat::count_file_page_use(self.phys, self.counted, now);
            self.counted = now;
        }
    }
}

// Pointer anchors and generation counters are only unique within a mounted
// filesystem. A different filesystem can reuse both after the old one drops.
#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
struct SharedFileIdentity {
    device: u64,
    anchor: usize,
}
fn shared_file_identity(ops: &dyn FileOps) -> SharedFileIdentity {
    SharedFileIdentity {
        device: ops.inode_attrs().dev,
        anchor: ops.mmap_backing_identity(),
    }
}

#[derive(Copy, Clone, Eq, PartialEq, Ord, PartialOrd)]
struct SharedFileKey {
    file: SharedFileIdentity,
    offset: u64,
}

/// One file's place in the cache: the entry that owns its writeback, and how
/// many of its pages still need that entry.
struct FileSlot {
    file: Arc<writeback::CachedFile>,
    /// The open that brought the file into the cache. Never replaced: every
    /// page's weak `ops` names it, which is how a page tells that its file
    /// still has an entry. Dropped only outside the cache lock.
    ops: Arc<dyn FileOps>,
    /// The open writeback writes through, once a mapping whose descriptor
    /// is open for writing has reached the file ([`writeback::note_writer`]).
    /// On a filesystem whose opens carry their access mode (9p, FUSE) the
    /// first open may be read-only and unable to commit a page.
    writer: Option<Arc<dyn FileOps>>,
    /// Pages with a mapping or a pending publication.
    held: usize,
    /// Pages listed in [`SharedFilePages::idle_dirty`].
    idle_dirty: usize,
}

struct SharedFilePages {
    by_phys: BTreeMap<u64, SharedFilePage>,
    by_file: BTreeMap<SharedFileKey, u64>,
    /// Every file that has a mapped or unwritten page. The entry holds the
    /// file open, which is what lets a dirty page outlive the last mapping
    /// and the last descriptor of its file (Linux: the inode's
    /// `address_space` owns the page, not the `mm` that dirtied it).
    files: BTreeMap<SharedFileIdentity, FileSlot>,
    /// Unmapped pages whose bytes the file does not have yet.
    idle_dirty: alloc::collections::BTreeSet<SharedFileKey>,
    /// Frames of pages removed from the cache while a writeback batch held
    /// them, with the number of holds left. The last release frees the frame.
    doomed: BTreeMap<u64, usize>,
    /// Unmapped clean pages kept for reuse, by frame: the list eviction
    /// takes its victims from (Linux reclaim works on an LRU list, never by
    /// scanning a mapping). Bounded by [`MAX_RETAINED_SHARED_FILE_PAGES`].
    idle_clean: alloc::collections::BTreeSet<u64>,
}

/// File entries no page needs any more, waiting to be dropped. An entry
/// may hold the last reference to its file, and dropping that can do
/// anything a close can — a FUSE RELEASE, a btrfs last-view teardown. The
/// release hooks that find an entry unused run under memory's VMA and
/// shared-mapping transactions, interrupts off; they park the entry here,
/// and it is dropped at the next point that holds no lock:
/// [`release_deferred_slots`], called by `munmap`, address-space teardown,
/// the flusher and every sync.
static DEFERRED_SLOTS: IrqSafeSpinLock<Vec<FileSlot>> = IrqSafeSpinLock::new(Vec::new());

fn defer_slot(slot: FileSlot) {
    DEFERRED_SLOTS.lock().push(slot);
}

/// Drop the parked entries. Only from a context that holds no lock.
pub(crate) fn release_deferred_slots() {
    let parked = core::mem::take(&mut *DEFERRED_SLOTS.lock());
    drop(parked);
}

/// What [`SharedFilePages::page_idle`] hands back for the caller to let go
/// of once the cache lock is released: the page's own frame and that of a
/// page evicted to make room for it, and the file's entry if this was the
/// last page that needed it.
#[derive(Default)]
struct IdleOutcome {
    frames: [Option<PhysAddr>; 2],
    slot: Option<FileSlot>,
}

/// What became of a page whose last mapping or publication went away.
enum IdleFate {
    /// Nothing can use it again: free the frame.
    Retire,
    /// Its bytes are not on the file yet.
    KeepDirty,
    /// Clean and reusable by a later mapping.
    KeepClean,
}

impl SharedFilePages {
    const fn new() -> Self {
        Self {
            by_phys: BTreeMap::new(),
            by_file: BTreeMap::new(),
            files: BTreeMap::new(),
            idle_dirty: alloc::collections::BTreeSet::new(),
            doomed: BTreeMap::new(),
            idle_clean: alloc::collections::BTreeSet::new(),
        }
    }

    fn key(identity: SharedFileIdentity, offset: u64) -> SharedFileKey {
        Self::key_from_ptr(identity, offset)
    }

    fn key_from_ptr(file: SharedFileIdentity, offset: u64) -> SharedFileKey {
        SharedFileKey { file, offset }
    }

    /// Remove a page from both indexes and from the dirty accounting. The
    /// caller owns the frame — but see [`Self::retire_phys`], which is what
    /// every path that goes on to free it must use.
    fn remove_phys(&mut self, phys: u64) -> Option<SharedFilePage> {
        let mut page = self.by_phys.remove(&phys)?;
        page.count_as(Default::default());
        let key = Self::key_from_ptr(page.identity, page.offset);
        assert_eq!(
            self.by_file.remove(&key),
            Some(phys),
            "shared-file indexes diverged"
        );
        writeback::page_filter_remove(page.identity);
        if page.idle_dirty {
            self.idle_dirty.remove(&key);
            if let Some(slot) = self.files.get_mut(&page.identity) {
                slot.idle_dirty = slot.idle_dirty.saturating_sub(1);
            }
            writeback::IDLE_DIRTY_PAGES.fetch_sub(1, Ordering::Relaxed);
        }
        if page.idle_clean {
            self.idle_clean.remove(&phys);
        }
        Some(page)
    }

    /// Remove a page and say which frame may be freed now. A page a
    /// writeback batch still holds gives `None`: its frame is parked in
    /// [`Self::doomed`] until [`Self::unpin`] releases the last hold, so the
    /// batch never reads a frame the allocator has handed out again.
    ///
    /// Only for a page that owes its file nothing: clean, listed as clean,
    /// and held by no batch (Linux never removes a dirty or writeback folio
    /// from its mapping but by truncation). A page that still may — a
    /// truncate or hole punch of its range, an unmount, a deliberate
    /// discard — goes through [`Self::retire_phys_discarding`].
    fn retire_phys(&mut self, phys: u64) -> Option<PhysAddr> {
        if let Some(page) = self.by_phys.get(&phys) {
            if page.dirty || page.idle_dirty || page.wb_pins != 0 {
                writeback::unwritten_page_removed(page);
            }
        }
        self.retire_phys_discarding(phys)
    }

    /// [`Self::retire_phys`] for a page whose unwritten bytes are no longer
    /// the file's: its range was truncated or punched, its device unmounted,
    /// or its file can never be written again.
    fn retire_phys_discarding(&mut self, phys: u64) -> Option<PhysAddr> {
        let page = self.remove_phys(phys)?;
        if page.mappings != 0 {
            // A page some mapping still maps: never removed by design, so
            // an invariant violation. Its frame must outlive the mappings
            // (it is never freed), and a store to it must not go unseen.
            // Its holds leave the file's entry with it.
            if let Some(slot) = self.files.get_mut(&page.identity) {
                slot.held = slot.held.saturating_sub(page.mappings);
            }
            ghost_removed_while_mapped(page);
            return None;
        }
        if page.wb_pins != 0 {
            self.doomed.insert(phys, page.wb_pins);
            None
        } else {
            Some(page.phys)
        }
    }

    /// Drop one writeback hold. Returns whether the page is still cached,
    /// and the frame to free if this was the last hold on a removed page.
    fn unpin(&mut self, phys: u64) -> (bool, Option<PhysAddr>) {
        if let Some(page) = self.by_phys.get_mut(&phys) {
            page.wb_pins = page.wb_pins.saturating_sub(1);
            page.count();
            return (true, None);
        }
        match self.doomed.get_mut(&phys) {
            Some(holds) if *holds > 1 => {
                *holds -= 1;
                (false, None)
            }
            Some(_) => {
                self.doomed.remove(&phys);
                (false, Some(PhysAddr::new(phys)))
            }
            None => (false, None),
        }
    }

    /// Record that the page at `phys` is about to gain a mapping or a
    /// pending publication. An idle page becomes its file's responsibility
    /// again: the entry is (re)created — around `ops`, or around the open
    /// that last vouched for the page — and the page leaves the idle-dirty
    /// list, since a mapping can now change it. Call BEFORE the counter
    /// moves.
    fn page_held(&mut self, phys: u64, ops: Option<&Arc<dyn FileOps>>) {
        let Some(page) = self.by_phys.get_mut(&phys) else {
            return;
        };
        if page.mappings != 0 || page.pending != 0 {
            return;
        }
        if page.wb_pins != 0 {
            // A batch is writing this page from an image taken while
            // nothing mapped it. A mapping can store to it from here on.
            page.redirtied = true;
        }
        let identity = page.identity;
        let key = Self::key_from_ptr(identity, page.offset);
        let was_dirty = core::mem::take(&mut page.idle_dirty);
        page.count();
        let was_listed_clean = core::mem::take(&mut page.idle_clean);
        let recorded = page.ops.clone();
        if was_listed_clean {
            self.idle_clean.remove(&phys);
        }
        if was_dirty {
            self.idle_dirty.remove(&key);
            writeback::IDLE_DIRTY_PAGES.fetch_sub(1, Ordering::Relaxed);
        }
        // A strong reference taken here is handed to the new entry, so it
        // is never the last one dropped under the cache lock.
        let Some(slot) = self.ensure_slot(identity, || ops.cloned().or_else(|| recorded.upgrade()))
        else {
            return;
        };
        slot.held += 1;
        if was_dirty {
            slot.idle_dirty = slot.idle_dirty.saturating_sub(1);
        }
        let entry_ops = Arc::downgrade(&slot.ops);
        if let Some(page) = self.by_phys.get_mut(&phys) {
            page.ops = entry_ops;
        }
    }

    /// The page at `phys` lost its last mapping and pending publication.
    /// Decide its fate — from recorded state, without looking at its bytes
    /// — and keep the accounting.
    fn page_idle(&mut self, phys: u64) -> IdleOutcome {
        let mut outcome = IdleOutcome::default();
        let Some(page) = self.by_phys.get(&phys) else {
            return outcome;
        };
        let identity = page.identity;
        let key = Self::key_from_ptr(identity, page.offset);
        let fate = idle_shared_page_fate(page);
        let mut unused = false;
        if let Some(slot) = self.files.get_mut(&identity) {
            slot.held = slot.held.saturating_sub(1);
            if matches!(fate, IdleFate::KeepDirty) {
                slot.idle_dirty += 1;
            }
            unused = writeback::slot_is_unused(slot);
        }
        match fate {
            // Clean, or of a file no open can ever write again.
            IdleFate::Retire => outcome.frames[0] = self.retire_phys_discarding(phys),
            IdleFate::KeepDirty => {
                if let Some(page) = self.by_phys.get_mut(&phys) {
                    page.idle_dirty = true;
                    page.write_due = None;
                    page.count();
                }
                self.idle_dirty.insert(key);
                writeback::IDLE_DIRTY_PAGES.fetch_add(1, Ordering::Relaxed);
            }
            IdleFate::KeepClean => outcome.frames[1] = self.keep_idle_clean(phys),
        }
        if unused {
            outcome.slot = self.remove_slot(identity);
        }
        outcome
    }

    /// List the unmapped clean page at `phys` for reuse. The list has a
    /// cap; past it one other listed page is evicted — one list operation,
    /// whatever the size of the cache — and its frame returned.
    fn keep_idle_clean(&mut self, phys: u64) -> Option<PhysAddr> {
        if let Some(page) = self.by_phys.get_mut(&phys) {
            page.idle_clean = true;
        }
        self.idle_clean.insert(phys);
        if self.idle_clean.len() <= MAX_RETAINED_SHARED_FILE_PAGES {
            return None;
        }
        let victim = self
            .idle_clean
            .iter()
            .find(|listed| **listed != phys)
            .copied()?;
        writeback::EVICTIONS.fetch_add(1, Ordering::Relaxed);
        self.retire_phys(victim)
    }

    /// Mark an idle page as holding bytes the file does not (a `write(2)`
    /// that raced a writeback batch). No-op for a mapped or listed page.
    /// `ops` is the open that made the change: if the file's entry has
    /// already been collected, it is what writeback will write through.
    fn mark_idle_dirty(&mut self, phys: u64, ops: &Arc<dyn FileOps>) {
        let Some(page) = self.by_phys.get_mut(&phys) else {
            return;
        };
        page.dirty = true;
        page.count();
        if page.idle_dirty || page.mappings != 0 || page.pending != 0 {
            return;
        }
        page.idle_dirty = true;
        // Off the idle-clean list too, or eviction could free the only copy
        // of what this page now owes the file.
        if core::mem::take(&mut page.idle_clean) {
            self.idle_clean.remove(&phys);
        }
        let key = Self::key_from_ptr(page.identity, page.offset);
        let identity = page.identity;
        self.idle_dirty.insert(key);
        writeback::IDLE_DIRTY_PAGES.fetch_add(1, Ordering::Relaxed);
        let Some(slot) = self.ensure_slot(identity, || Some(Arc::clone(ops))) else {
            return;
        };
        slot.idle_dirty += 1;
        let entry_ops = Arc::downgrade(&slot.ops);
        if let Some(page) = self.by_phys.get_mut(&phys) {
            page.ops = entry_ops;
        }
    }

    /// The entry for `identity`, created around the open `owner` yields if
    /// the file has none. `None` when there is no entry and no open to make
    /// one from.
    fn ensure_slot(
        &mut self,
        identity: SharedFileIdentity,
        owner: impl FnOnce() -> Option<Arc<dyn FileOps>>,
    ) -> Option<&mut FileSlot> {
        if let alloc::collections::btree_map::Entry::Vacant(vacant) = self.files.entry(identity) {
            let ops = owner()?;
            writeback::filter_add(identity);
            vacant.insert(FileSlot {
                file: writeback::CachedFile::new(identity),
                ops,
                writer: None,
                held: 0,
                idle_dirty: 0,
            });
        }
        self.files.get_mut(&identity)
    }

    /// Remove a file's entry. The caller drops it outside the cache lock:
    /// it may hold the last reference to the file.
    fn remove_slot(&mut self, identity: SharedFileIdentity) -> Option<FileSlot> {
        let slot = self.files.remove(&identity)?;
        writeback::filter_remove(identity);
        Some(slot)
    }

    /// An idle page's bytes reached the file (or stopped mattering).
    fn clear_idle_dirty(&mut self, phys: u64) {
        let Some(page) = self.by_phys.get_mut(&phys) else {
            return;
        };
        if !core::mem::take(&mut page.idle_dirty) {
            return;
        }
        page.count();
        let key = Self::key_from_ptr(page.identity, page.offset);
        let identity = page.identity;
        self.idle_dirty.remove(&key);
        writeback::IDLE_DIRTY_PAGES.fetch_sub(1, Ordering::Relaxed);
        if let Some(slot) = self.files.get_mut(&identity) {
            slot.idle_dirty = slot.idle_dirty.saturating_sub(1);
        }
    }
}

static SHARED_FILE_PAGES: IrqSafeSpinLock<SharedFilePages> =
    IrqSafeSpinLock::new(SharedFilePages::new());

/// Clean idle pages retained between mappings. Dirty pages remain cached
/// until an explicit writeback makes them reclaimable; dropping them would
/// lose MAP_SHARED writes. Linux makes the same distinction in its page cache.
const MAX_RETAINED_SHARED_FILE_PAGES: usize = 1024;

/// `page` caches `ops`'s file. A page with live mappings or pending holds is
/// pinned by those mappers' strong `FileOps` references, so its identity
/// cannot have been reused. An idle page falls into one of two regimes:
///
/// - No cache generation: the filesystem never vouched for the page, and its
///   identity may be a recycled object address, so the recording open must
///   still be alive — otherwise a recycled identity could adopt another
///   file's stale page.
/// - A cache generation is recorded: the filesystem opted into the
///   generation discipline, which is only sound with a stable per-file
///   `mmap_backing_identity` (a volume-anchored token, never a per-open
///   address). Identity plus the generation checks at the call sites are
///   the guard then, and the recording open need not outlive the page —
///   that is what lets a later open of the same file reuse it.
///
/// `identity` contains the filesystem device and anchor, computed before
/// taking the cache lock (a filesystem may lock or allocate to answer it).
fn shared_page_matches_ops(page: &SharedFilePage, identity: SharedFileIdentity) -> bool {
    page.identity == identity
        && (page.mappings != 0
            || page.pending != 0
            || page.ops.upgrade().is_some()
            || page.cache_generation.is_some())
}

fn retain_pending_shared_page(page: &mut SharedFilePage) {
    page.pending = page
        .pending
        .checked_add(1)
        .expect("shared-file pending hold overflow");
}

/// What to do with a page that has just lost its last mapping and pending
/// publication. Decided from recorded state alone: this runs under the
/// cache lock on every unmap, exit and failed publication, and a 4 KiB
/// compare per page there — let alone a walk of the cache — is exactly the
/// kind of work those paths must not do.
/// Whether a cached page is its file's content for its range — what a read
/// copies and a fault maps, as Linux's page-cache folio is for every reader
/// (`filemap_read`, `filemap_fault`). A dirty page, one listed as unwritten,
/// one a writeback batch holds, and a mapped or pending one always are:
/// they may hold bytes the file does not have yet. Only a clean, idle,
/// unpinned page whose generation no longer matches the file's
/// (`generation`) is not — the file may have changed under it — and only
/// such a page is ever replaced by a fresh filesystem read.
fn shared_page_authoritative(page: &SharedFilePage, generation: Option<u64>) -> bool {
    page.dirty
        || page.idle_dirty
        || page.wb_pins != 0
        || page.mappings != 0
        || page.pending != 0
        || (generation.is_some() && page.cache_generation == generation)
}

fn idle_shared_page_fate(page: &SharedFilePage) -> IdleFate {
    if page.wb_pins != 0 {
        // A batch is writing an image of this page taken earlier, and will
        // decide what the page owes when it completes.
        return IdleFate::KeepDirty;
    }
    if page.cache_generation.is_none() && page.ops.upgrade().is_none() {
        // No file entry holds the file open (it would keep `ops` alive) and
        // no generation discipline vouches for the page, so no writeback
        // can ever reach it again and its identity cannot be trusted across
        // opens; retaining the frame only leaks it. A generation-carrying
        // page is the opposite case: its file is identified by (identity,
        // generation), a later open can still reuse it, and the cap on the
        // idle-clean list bounds retention.
        return IdleFate::Retire;
    }
    if page.dirty {
        // The page holds a store the file does not have: it is the only
        // copy. It stays, owned by its file's entry — Linux keeps such a
        // folio in the inode's page cache past `munmap` and `exit_mmap` in
        // exactly this way.
        return IdleFate::KeepDirty;
    }
    if page.cache_generation.is_none() {
        IdleFate::Retire
    } else {
        IdleFate::KeepClean
    }
}

/// Consumable reservation for the canonical pages selected by one mmap
/// attempt. Drop is abort. A successful VMA publication calls [`Self::commit`]
/// after memory's SHARED retain hooks have recorded committed mappings.
pub(crate) struct SharedFilePublication {
    phys: Vec<PhysAddr>,
    active: bool,
}

/// Reuse a complete generation-valid run of generic shared-file pages.
/// Pending holds close the gap between this lookup and VMA publication.
pub(crate) fn reserve_cached_shared_file_pages(
    ops: &Arc<dyn FileOps>,
    offset: u64,
    count: usize,
) -> Option<(Vec<PhysAddr>, SharedFilePublication)> {
    let generation = ops.mmap_cache_generation()?;
    let identity = shared_file_identity(ops.as_ref());
    let mut canonical = Vec::new();
    canonical.try_reserve_exact(count).ok()?;
    {
        let mut pages = SHARED_FILE_PAGES.lock();
        for index in 0..count {
            let page_offset = offset.checked_add(index as u64 * 4096)?;
            let key = SharedFilePages::key(identity, page_offset);
            let phys = *pages.by_file.get(&key)?;
            let page = pages.by_phys.get(&phys)?;
            if !shared_page_matches_ops(page, identity)
                || !shared_page_authoritative(page, Some(generation))
            {
                return None;
            }
            canonical.push(PhysAddr::new(phys));
        }
        for phys in &canonical {
            pages.page_held(phys.raw(), Some(ops));
            let page = pages
                .by_phys
                .get_mut(&phys.raw())
                .expect("validated shared-file page disappeared under cache lock");
            retain_pending_shared_page(page);
        }
    }
    let publication = SharedFilePublication {
        phys: canonical.clone(),
        active: true,
    };
    if ops.mmap_cache_generation() != Some(generation) {
        let mut pages = SHARED_FILE_PAGES.lock();
        for phys in &canonical {
            if let Some(page) = pages.by_phys.get_mut(&phys.raw()) {
                page.cache_generation = None;
            }
        }
        drop(pages);
        drop(publication);
        return None;
    }
    Some((canonical, publication))
}

impl SharedFilePublication {
    pub(crate) fn commit(mut self) {
        self.release_pending();
    }

    fn release_pending(&mut self) {
        if !self.active {
            return;
        }
        // Capacity is reserved before IRQs are masked. At most one page can
        // become free for each reservation held by this publication, and at
        // most one file entry unused.
        let mut free = Vec::with_capacity(self.phys.len() * 2);
        let mut unused: Vec<FileSlot> = Vec::with_capacity(self.phys.len());
        {
            let mut pages = SHARED_FILE_PAGES.lock();
            for phys in &self.phys {
                let idle = {
                    let page = pages
                        .by_phys
                        .get_mut(&phys.raw())
                        .expect("pending shared-file publication lost its canonical page");
                    assert!(page.pending != 0, "shared-file pending hold underflow");
                    page.pending -= 1;
                    page.mappings == 0 && page.pending == 0
                };
                if idle {
                    let outcome = pages.page_idle(phys.raw());
                    free.extend(outcome.frames.into_iter().flatten());
                    unused.extend(outcome.slot);
                }
            }
        }
        // A publication can be released from a fault under memory's
        // locks: park the entries rather than drop them here.
        for slot in unused {
            defer_slot(slot);
        }
        self.active = false;
        for phys in free {
            narf_memory::free_frame(narf_memory::PhysFrame::new(phys));
        }
    }
}

impl Drop for SharedFilePublication {
    fn drop(&mut self) {
        self.release_pending();
    }
}

fn current_address_space_id() -> Option<u64> {
    crate::handlers::active_user_as().map(|address_space| address_space.identity())
}

/// Resolve a fault on a demand-paged file mapping. Shared mappings return a
/// retained file/cache frame; private mappings read into a newly allocated
/// frame whose ownership transfers to the faulting address space.
///
/// Installed into `narf-memory` as the `RegionPerms::FILE_DEMAND` hook (see
/// `sys_mmap`), which is why this lives with the mapping owners rather than
/// with the syscall: the owner table is already the thing that knows which
/// file a user address belongs to, and it is the reference that keeps that
/// file alive while the mapping exists.
///
/// The lock is dropped before entering the file. `FileOps::mmap_fault` may
/// allocate and take its own locks — a BPF arena installs a kernel page-table
/// entry inside it — and holding an owner bucket across that would put this
/// lock beneath every lock any demand-pageable file might take, on a path
/// entered from the page-fault handler. `address_space_id` comes from the
/// owning `AddressSpace`, not the CPU's currently active user root: ptrace may
/// fault a stopped tracee's file-backed page while the tracer's root is live.
/// What a resolved generic shared fault can tell the fault-around
/// expansion: the owner row that served it. Only the generic path
/// produces one — a private copy and a direct-provider page have no
/// cache window to widen into.
struct FaultExpansion {
    owner_base: u64,
    owner_len: u64,
    ops: Arc<dyn FileOps>,
    offset: u64,
}

/// The single-page fault hook installed in `narf-memory`: resolve one
/// page through [`demand_frame_inner`], then — for a generic shared
/// fault only — widen it through [`fault_around`]. The expansion lives
/// here, in the single-page entry, and never in the fill core: that is
/// what makes bulk faulting acyclic (see `demand_alloc_range` in
/// `narf-memory` and [`demand_frames_batch`] below).
pub(crate) fn demand_frame(address_space_id: u64, vaddr: u64) -> Result<u64, FileFaultError> {
    // The faulting task's id rides along so the fill counts as a minor
    // (page-cache hit) or major (file read) fault for that task.
    let task = crate::handlers::current_task_id();
    let (phys, expansion) = match demand_frame_inner(address_space_id, vaddr, task) {
        Err(FileFaultError::NoOwner) => (segment_frame(address_space_id, vaddr, task)?, None),
        other => other?,
    };
    if let Some(expansion) = expansion {
        // A recorded batch (#737 step 2) outranks the fixed window:
        // the caller once named this whole range as its upcoming scan,
        // so the first fault inside it restores the batch in one bulk
        // operation. Only when no batch covers the fault does the
        // window heuristic run.
        if restore_recorded_batch(address_space_id, vaddr & !0xFFF) {
            return Ok(phys);
        }
        fault_around(
            address_space_id,
            vaddr & !0xFFF,
            expansion.owner_base,
            expansion.owner_len,
            &expansion.ops,
            expansion.offset,
        );
    }
    Ok(phys)
}

/// [`demand_frame_inner`] for a page of a System V segment, which is no file here.
fn segment_frame(address_space_id: u64, vaddr: u64, task: u64) -> Result<u64, FileFaultError> {
    let watch = FillWatch::start();
    match crate::handlers::shm_fault(address_space_id, vaddr & !0xFFF) {
        None => Err(FileFaultError::NoOwner),
        Some(Ok(phys)) => {
            note_file_fault(task, watch.was_read());
            Ok(phys)
        }
        Some(Err(ShmemError::NoMemory(_))) => Err(FileFaultError::NoMemory(None)),
        Some(Err(_)) => Err(FileFaultError::Bus),
    }
}

/// The batch fill hook installed in `narf-memory` beside
/// [`demand_frame`]: supply frames for a run of pages a bulk fault
/// claimed — a fully cached run in one fill ([`fill_cached_run`]),
/// anything else one page at a time through the same fill core. A page
/// that cannot be supplied keeps its zero slot — a per-page refusal
/// the batch skips. Fill-only by construction: this path never calls
/// [`demand_frame`] (so it never expands a window) and never installs
/// a leaf, so a batch fill cannot re-enter the fault machinery.
pub(crate) fn demand_frames_batch(address_space_id: u64, first_vaddr: u64, out: &mut [u64]) {
    // One cached run at a time: a run that is fully cached fills in one
    // owner resolution, one cache reservation, and one owner-bucket lock
    // hold for the writeback registrations. Anything a run cannot serve
    // — an uncached page, a row change, a private-copy or provider row —
    // falls back to one page through `demand_frame_inner`, which is the
    // same fill the batch used to run for every page, and the run is
    // retried from the next page (its row may differ).
    let mut index = 0usize;
    while index < out.len() {
        let vaddr = first_vaddr.saturating_add((index as u64).saturating_mul(4096));
        if let Some(consumed) = fill_cached_run(address_space_id, vaddr, &mut out[index..]) {
            index += consumed;
        } else {
            // Batch prefetch, never a fault: fault_task 0, so the fill
            // counts nothing even when it reads from the file.
            let found = match demand_frame_inner(address_space_id, vaddr, 0) {
                Err(FileFaultError::NoOwner) => segment_frame(address_space_id, vaddr, 0),
                other => other.map(|(phys, _)| phys),
            };
            if let Ok(phys) = found {
                out[index] = phys;
            }
            index += 1;
        }
    }
}

/// Fill a run of pages from one generic shared owner, resolving the
/// owner once and reserving the whole cached run in one cache-lock
/// hold (#745). Returns the number of pages consumed — always the whole
/// run: a page whose retain or writeback registration fails keeps its
/// zero slot, exactly as the per-page fill leaves it — or `None` when
/// the run cannot be served this way (no covering row, a private-copy
/// or direct-provider row, a page at or past EOF, or any page of the
/// run missing from the cache), in which case the caller fills one page
/// through [`demand_frame_inner`] and retries from the next page.
///
/// The fill is the per-page generic-fallback fill with the per-page
/// repetitions removed: one owner resolution, one
/// `reserve_cached_shared_file_pages` for the run, one retain per page,
/// one publication commit, one owner-bucket lock hold for the writeback
/// registrations. Every per-page decision — the EOF check, the
/// generation revalidation, the covering-row re-check at registration —
/// is the same check the single-page fill makes, at the same point
/// relative to its fill; a concurrent replace, truncate, or write lands
/// a page in the same outcome (`Recorded`, `Revoked`, or a zero slot
/// with its hold released) either way.
fn fill_cached_run(address_space_id: u64, first_vaddr: u64, out: &mut [u64]) -> Option<usize> {
    let first_page = first_vaddr & !0xFFFu64;
    let owner_bucket = existing_mapping_owners(address_space_id)?;
    let (offset, ops, owner_base, owner_len, writable) = {
        let owners = owner_bucket.lock();
        let owner = find_owner(&owners, first_page)?;
        if owner.private_copy || owner.writeback.is_none() {
            return None;
        }
        (
            owner.file_offset.checked_add(first_page - owner.base)?,
            Arc::clone(&owner.ops),
            owner.base,
            owner.len,
            // A row that does not say is taken to be writable.
            owner
                .provenance
                .as_ref()
                .is_none_or(|provenance| provenance.writable),
        )
    };
    // The run is the pages of `out` the covering row serves, clamped to
    // the file: the single-page fill SIGBUSes a page at or past EOF, so
    // such a page is left to it — and every later page of the row is
    // past EOF too, so the clamp ends the run.
    let row_end = owner_base.saturating_add(owner_len);
    let mut run = (row_end.saturating_sub(first_page) / 4096) as usize;
    run = run.min(out.len());
    if run == 0 {
        return None;
    }
    let size = ops.stat().size;
    if offset >= size {
        return None;
    }
    run = run.min(((size - offset).div_ceil(4096)) as usize);
    if run == 0 {
        return None;
    }
    let expected_generation = ops.mmap_cache_generation();
    let (phys, publication) = reserve_cached_shared_file_pages(&ops, offset, run)?;
    // Retain before the commit, as the single-page fill does; a page
    // whose retain fails (its cache page went away between the reserve
    // and here) keeps a zero slot and no hold.
    let mut retained = Vec::new();
    if retained.try_reserve_exact(run).is_err() {
        drop(publication);
        return None;
    }
    retained.resize(run, false);
    let mut any_retained = false;
    for (index, page_phys) in phys.iter().enumerate() {
        let ok = if writable {
            retain_shared_file_page_writable(page_phys.raw())
        } else {
            retain_shared_file_page(page_phys.raw())
        };
        retained[index] = ok;
        any_retained |= ok;
    }
    publication.commit();
    if writable && any_retained {
        // Idempotent per open (see `note_writer`): one call per run
        // names the same writer the single-page fill names per page.
        writeback::note_writer(&ops);
    }
    // One owner-bucket lock hold for the whole run's registrations. The
    // row cannot change under the lock, but it may have been replaced
    // between resolution and here, so each page re-checks its covering
    // row exactly as the single-page fill does; a page whose row is
    // gone keeps a zero slot, and its hold is released below. `out`
    // arrives zeroed (the batch hook contract), so a slot stays zero
    // exactly when its page was not retained or its registration
    // failed, and the failures are re-derived from `out` rather than
    // collected in a second allocation.
    {
        let mut owners = owner_bucket.lock_mut();
        for index in 0..run {
            if !retained[index] {
                continue;
            }
            let page = first_page.saturating_add((index as u64).saturating_mul(4096));
            // The reserve proved every run offset in range, so this
            // cannot saturate; the re-check below would refuse the page
            // if it ever did.
            let page_offset = offset.saturating_add((index as u64).saturating_mul(4096));
            let outcome = match find_owner_mut(&mut owners, page).filter(|mapping| {
                Arc::ptr_eq(&mapping.ops, &ops)
                    && mapping.file_offset.checked_add(page - mapping.base) == Some(page_offset)
            }) {
                None => WritebackRegistration::Failed,
                Some(mapping) => register_writeback(
                    mapping,
                    page,
                    page_offset,
                    phys[index],
                    &ops,
                    expected_generation,
                ),
            };
            if !matches!(outcome, WritebackRegistration::Failed) {
                out[index] = phys[index].raw();
            }
        }
    }
    for (index, page_phys) in phys.iter().enumerate() {
        if retained[index] && out[index] == 0 {
            let released = release_shared_file_page(page_phys.raw());
            debug_assert!(released);
        }
    }
    Some(run)
}

/// Recording a fetched frame as its owner row's writeback fallback has
/// three outcomes, because a fill runs lock-free and the world may have
/// moved since its entry checks:
///
/// - `Recorded`: the slot now names the frame. It is written only for
///   a fill publication can still adopt — see `Revoked`.
/// - `Revoked`: the file changed under the fill — its size shrank
///   past this page, or its cache generation moved (any content
///   mutation bumps it). The filesystems publish the new EOF and bump
///   the generation BEFORE revoking mappings (the #690 truncate
///   ordering), and this check runs under the same owner-bucket lock
///   as the zap's owner mirror (`zap_owner_rows_locked`), so a
///   shrink that crossed this page is always visible here by the
///   time registration could land after the mirror pass. In that
///   interleave the truncate zap has cancelled this fault's demand
///   claim, `finish_demand_page` will refuse publication, and the
///   fault path will release the frame's mapping hold through its
///   false path; writing the slot anyway would leave the RETAINED
///   row naming a frame no mapping holds, and a later msync would
///   write back through it. So the slot is left empty — the "no
///   fallback frame" state every consumer already honours — and the
///   frame is still returned, with its hold, for memory's finish to
///   dispose of. A generation move without a shrink (a racing write)
///   takes the same branch: the page may well publish, just without
///   a fallback record; the frame remains the canonical cache page,
///   reachable by the cache-side flush (`flush_shared_pages_for_ops`),
///   which is the same reach the flush lifecycle gives any fallback
///   page whose owner has unmapped it.
/// - `Failed`: the row (or its writeback table, or the capacity to
///   extend it) is gone, so no publication may proceed — the
///   historical outcome: release the hold here and fail the fault.
enum WritebackRegistration {
    Recorded,
    Revoked,
    Failed,
}

/// Record one fetched frame as `mapping`'s writeback fallback. The
/// caller holds the owner-bucket lock and has already re-checked that
/// `mapping` is still the row covering `page` for `ops` at `offset`
/// (the race the single-page fill's second lookup guards). Shared by
/// the single-page fill and the batch run fill so the two paths cannot
/// drift: the slot logic, the EOF/generation revalidation, and the
/// stale-identity overwrite are one implementation.
fn register_writeback(
    mapping: &mut MappingOwner,
    page: u64,
    offset: u64,
    phys: PhysAddr,
    ops: &Arc<dyn FileOps>,
    expected_generation: Option<u64>,
) -> WritebackRegistration {
    let Some(writeback) = mapping.writeback.as_mut() else {
        return WritebackRegistration::Failed;
    };
    let index = ((page - mapping.base) >> 12) as usize;
    if index >= writeback.phys.len()
        && writeback
            .phys
            .try_reserve_exact(index + 1 - writeback.phys.len())
            .is_err()
    {
        return WritebackRegistration::Failed;
    }
    if index >= writeback.phys.len() {
        writeback.phys.resize(index + 1, PhysAddr::new(0));
    }
    if offset >= ops.stat().size || ops.mmap_cache_generation() != expected_generation {
        return WritebackRegistration::Revoked;
    }
    let slot = &mut writeback.phys[index];
    // A prior leaf-install failure can leave a safe, unretained cache
    // identity in this writeback slot. The memory fault path balanced
    // that page's mapping reference; overwrite the stale identity on
    // retry before publication.
    *slot = phys;
    WritebackRegistration::Recorded
}

/// Whether a file page has to be read for a fault, which makes it a major one
/// (`VM_FAULT_MAJOR`, or `FAULT_FLAG_TRIED` if another task reads it).
struct FillWatch {
    /// The bytes the calling thread has read from disks, and how often it has
    /// slept.
    before: (u64, u64),
}

impl FillWatch {
    fn now() -> (u64, u64) {
        crate::task::with_task_local(crate::handlers::current_task_id(), |task| {
            (task.storage_io.bytes().0, task.cputime.switches().0)
        })
        .unwrap_or_default()
    }

    fn start() -> Self {
        Self {
            before: Self::now(),
        }
    }

    /// A page that is in memory is there without either.
    fn was_read(&self) -> bool {
        Self::now() != self.before
    }
}

/// Count the file fault that this fill serves. `fault_task == 0` means batch
/// prefetch (the `fault_around` window / a recorded batch) or a test: never a
/// fault, so it counts nothing.
#[inline]
fn note_file_fault(task: u64, major: bool) {
    if task != 0 {
        narf_lib::kstat::account_fault(task, major);
    }
}

/// Resolve one page for a demand fault, returning the frame and, for a
/// generic shared fault, the [`FaultExpansion`] the caller may widen.
/// Fill-only: this function never expands a window and never installs
/// a leaf — it is the whole of what `demand_frame` did before
/// fault-around existed, shared by the single-page hook and the batch
/// fill hook.
fn demand_frame_inner(
    address_space_id: u64,
    vaddr: u64,
    fault_task: u64,
) -> Result<(u64, Option<FaultExpansion>), FileFaultError> {
    let page = vaddr & !0xFFFu64;
    let owner_bucket = existing_mapping_owners(address_space_id).ok_or(FileFaultError::NoOwner)?;
    let (offset, ops, generic_fallback, private_copy, zero_from, owner_base, owner_len, writable) = {
        let owners = owner_bucket.lock();
        let owner = find_owner(&owners, page).ok_or(FileFaultError::NoOwner)?;
        (
            owner
                .file_offset
                .checked_add(page - owner.base)
                .ok_or(FileFaultError::Bus)?,
            Arc::clone(&owner.ops),
            owner.writeback.is_some(),
            owner.private_copy,
            owner.zero_from,
            owner.base,
            owner.len,
            // A row that does not say is taken to be writable.
            owner
                .provenance
                .as_ref()
                .is_none_or(|provenance| provenance.writable),
        )
    };
    if private_copy {
        let watch = FillWatch::start();
        // The mapping keeps this copy, so its own policy places it.
        let phys = crate::handlers::load_file_demand_page(&ops, offset, || {
            narf_memory::alloc_private_file_frame(address_space_id, page)
        })?;
        note_file_fault(fault_task, watch.was_read());
        // `padzero()`: the bytes from an ELF segment's `p_filesz` to the end of
        // that page are `.bss` and must read as zero, not as whatever the file
        // holds there. Only this private copy is touched.
        if let Some(zero_from) = zero_from {
            // `saturating_sub`, not `checked_sub`: a page that begins at or
            // after the zero point is zero in its entirety, not left alone.
            let in_page = zero_from.saturating_sub(offset);
            if in_page < 4096 {
                // SAFETY: `phys` is the frame just allocated for this mapping
                // and is reachable through the kernel direct map; nothing else
                // can observe it until this returns.
                unsafe {
                    core::ptr::write_bytes(
                        phys.kernel_mut_ptr::<u8>().add(in_page as usize),
                        0,
                        4096 - in_page as usize,
                    );
                }
            }
        }
        return Ok((phys.raw(), None));
    }
    if !generic_fallback {
        // `filemap_fault`: an I/O-backed direct provider returns Pending with
        // this task's executor waker registered on its cache fill. The common
        // synchronous bridge parks the faulting own-stack task until that
        // waker fires; it does not spin on a folio owned by another task.
        //
        // `__folio_lock_or_retry` under `FAULT_FLAG_KILLABLE`: a fatal signal
        // ends the park. The fill goes on without this task; the trap
        // handler finds the fatal signal pending when this fault fails and
        // delivers it instead of a SIGBUS.
        let watch = FillWatch::start();
        return crate::killable_wait::mmap_fault(&ops, offset)
            .map_err(|_: crate::killable_wait::Killed| FileFaultError::Bus)?
            .ok_or(FileFaultError::Bus)?
            .map_err(|error| fault_error(&ops, error))
            .map(|phys| {
                note_file_fault(fault_task, watch.was_read());
                (phys, None)
            });
    }

    // Linux filemap_fault first looks in the inode page cache, then reads a
    // missing folio. The pending publication pins this canonical fallback
    // page while the mapping owner is revalidated after filesystem I/O.
    // `filemap_fault`: a page at or past i_size is SIGBUS, not unmapped.
    if offset >= ops.stat().size {
        return Err(FileFaultError::Bus);
    }
    let mut attempts = 0usize;
    let watch = FillWatch::start();
    let (phys, publication, expected_generation) = loop {
        let changes_at_read = writeback::content_changes(ops.mmap_backing_identity());
        let expected_generation = ops.mmap_cache_generation();
        if let Some((phys, publication)) = reserve_cached_shared_file_pages(&ops, offset, 1) {
            break (
                *phys.first().ok_or(FileFaultError::NoMemory(None))?,
                publication,
                expected_generation,
            );
        }
        // A page of the file's cache, which only the task's policy places.
        let candidate =
            crate::handlers::load_file_demand_page(&ops, offset, narf_memory::alloc_cache_frame)?;
        let mut candidates = Vec::new();
        if candidates.try_reserve_exact(1).is_err() {
            narf_memory::free_frame(narf_memory::PhysFrame::new(candidate));
            return Err(FileFaultError::NoMemory(None));
        }
        candidates.push(candidate);
        attempts += 1;
        // A fill that raced a change to the file — a truncate, a write —
        // read bytes from before it; published, the page would keep them
        // (the change's invalidation has already run) and a mapping would
        // show them. Linux's fault holds the folio lock and
        // `invalidate_lock` against both; here the generation sampled
        // before the read is checked under the cache lock, and a stale fill
        // is read again.
        let checked = (attempts < FRESH_FILL_ATTEMPTS).then_some(changes_at_read);
        if let Some((phys, publication)) = publish_shared_file_pages_checked(
            &ops,
            offset,
            candidates,
            expected_generation,
            checked,
        ) {
            break (
                *phys.first().ok_or(FileFaultError::NoMemory(None))?,
                publication,
                expected_generation,
            );
        }
    };
    let major = watch.was_read();
    let retained = if writable {
        retain_shared_file_page_writable(phys.raw())
    } else {
        retain_shared_file_page(phys.raw())
    };
    if !retained {
        drop(publication);
        return Err(FileFaultError::NoOwner);
    }
    publication.commit();
    if writable {
        // This mapping can dirty the page it just took: its open is the one
        // to write the file back through.
        writeback::note_writer(&ops);
    }

    // Recording the fetched frame as the owner row's writeback fallback
    // re-checks the covering row: this fill ran lock-free and the world
    // may have moved since the resolution above (see
    // [`WritebackRegistration`]).
    let registration = {
        let mut owners = owner_bucket.lock_mut();
        match find_owner_mut(&mut owners, page).filter(|mapping| {
            Arc::ptr_eq(&mapping.ops, &ops)
                && mapping.file_offset.checked_add(page - mapping.base) == Some(offset)
        }) {
            None => WritebackRegistration::Failed,
            Some(mapping) => {
                register_writeback(mapping, page, offset, phys, &ops, expected_generation)
            }
        }
    };
    if matches!(registration, WritebackRegistration::Failed) {
        let released = release_shared_file_page(phys.raw());
        debug_assert!(released);
        return Err(FileFaultError::NoOwner);
    }
    // The faulting page is fully published and no lock is held. Report
    // the owner row so the caller (`demand_frame`) can widen the win
    // for a sequential reader before the fault returns
    // (`do_fault_around`, #734) — the expansion itself lives there,
    // never in this fill core.
    //
    note_file_fault(fault_task, major);
    Ok((
        phys.raw(),
        Some(FaultExpansion {
            owner_base,
            owner_len,
            ops,
            offset,
        }),
    ))
}

/// Count the faults that Linux takes to populate pages. `populate` does it and
/// returns how many pages came in, of a file or else of anonymous memory.
pub(crate) fn account_populated(file: bool, populate: impl FnOnce() -> usize) {
    let watch = FillWatch::start();
    let pages = populate() as u64;
    let read = file && watch.was_read();
    let faults = match file {
        // Each brings in the pages around it too.
        true => pages.div_ceil(FAULT_AROUND_PAGES),
        false => pages,
    };
    // The first one reads, and reads ahead for the rest.
    let major = u64::from(read && faults != 0);
    if major != 0 {
        narf_lib::kstat::account_populated(true, major);
    }
    if faults > major {
        narf_lib::kstat::account_populated(false, faults - major);
    }
}

/// Linux's `fault_around_bytes` (64 KiB): the window one fault tries to
/// make resident around itself, the faulting page included.
const FAULT_AROUND_PAGES: u64 = 16;

/// `mm/filemap.c::do_fault_around`: after a generic shared fault has
/// resolved its page, install a bounded window of neighbours so a
/// sequential scan stops trapping once per page (#734).
///
/// The window is [`FAULT_AROUND_PAGES`] pages, aligned in the mapping's
/// own page space (first index `fault_index & !(FAULT_AROUND_PAGES - 1)`,
/// the alignment Linux applies in file-offset space), clamped to the
/// owner row that served the fault and to the file's current `i_size`:
/// a page at or past EOF can only SIGBUS, so there is nothing to install
/// for it, and a mapping may legitimately extend past EOF.
///
/// The window is installed by ONE `AddressSpace::demand_alloc_range`
/// call (#737): the batch claims the whole window atomically, fills it
/// through the batch hook ([`demand_frames_batch`] — this fault path's
/// own fill core, so an installed neighbour carries the same cache
/// fill, generation stamp, and writeback registration as a faulted
/// page), and publishes each page through the single fault's own
/// transaction. The batch skips the faulting page itself — its ticket
/// is held by the fault that triggered this — and any page a peer is
/// mid-fault on. As landed in #736 this loop instead drove
/// `demand_alloc_page` once per neighbour behind a recursion guard
/// (`FAULT_AROUND_ACTIVE`), because every call re-entered
/// [`demand_frame`] and would expand in turn; the batch's fill cannot
/// re-enter the fault path at all, so the guard's reason for existing
/// is gone and the guard is deleted, not bypassed. The result is
/// deliberately discarded: a neighbour that cannot be installed
/// (racing unmap, reclaim pressure, a fill error) fails silently and
/// its next real touch faults it in the ordinary way. Only the
/// faulting page's own outcome, already decided by the caller, is ever
/// reported, so a fill error here can never fail the original fault.
///
/// Installation needs the faulting space's page-table root live on
/// this CPU — the batch's safety contract, as it was for the per-page
/// path. When the space active here is a different one (a ptrace
/// remote access faulting a stopped tracee's page through this hook),
/// expansion is skipped and the fault keeps its single-page service.
fn fault_around(
    address_space_id: u64,
    fault_page: u64,
    owner_base: u64,
    owner_len: u64,
    ops: &Arc<dyn FileOps>,
    fault_offset: u64,
) {
    let Some(aspace) = crate::handlers::active_user_as() else {
        return;
    };
    if aspace.identity() != address_space_id {
        return;
    }
    let owner_pages = owner_len.div_ceil(4096);
    if owner_pages <= 1 {
        return;
    }
    let fault_index = (fault_page - owner_base) / 4096;
    let window_first = fault_index & !(FAULT_AROUND_PAGES - 1);
    let mut window_last = (window_first + FAULT_AROUND_PAGES).min(owner_pages);
    // Nothing at or past i_size is installable; clamp the window to
    // the pages that begin below EOF, exactly the set the per-page
    // loop's `>= size` skip admitted.
    let owner_file_offset = fault_offset - fault_index * 4096;
    let size = ops.stat().size;
    if size <= owner_file_offset {
        return;
    }
    window_last = window_last.min((size - owner_file_offset).div_ceil(4096));
    if window_last <= window_first {
        return;
    }
    let first_va = owner_base + window_first * 4096;
    let pages = window_last - window_first;
    // SAFETY: `aspace` is the space active on this CPU (identity
    // checked above) inside its own page fault, so its root is the
    // live one and paging is enabled — the batch's contract, and the
    // same one the trap path's `demand_page` call on this fault
    // satisfies. The result is advisory and discarded by design (see
    // above).
    let _ = unsafe { aspace.demand_alloc_range(narf_memory::VirtAddr::new(first_va), pages) };
}

/// `vmf_error`: `-ENOMEM` waits for reclaim and retries (`VM_FAULT_OOM`);
/// every other filesystem error is `VM_FAULT_SIGBUS`. `ops` is the file whose
/// page was refused: shared memory waits where the policy at the address puts
/// the page, a regular file's cache where the task's own does.
pub(crate) fn fault_error(ops: &Arc<dyn FileOps>, error: FsError) -> FileFaultError {
    match error {
        FsError::OutOfMemory if ops.with_shared_policy(&mut |_| {}) => {
            FileFaultError::NoMemory(None)
        }
        FsError::OutOfMemory => FileFaultError::NoMemory(narf_memory::request_cache_room()),
        _ => FileFaultError::Bus,
    }
}

/// Whether the canonical cache already holds a page a fault for
/// `(identity, offset)` would reuse: the same validity rule
/// [`reserve_cached_shared_file_pages`] applies (a mapped or pending page
/// counts regardless of generation; an idle one must still carry the
/// file's current generation), but without taking a pending hold, so a
/// population scan does not perturb the retention state it is only
/// observing.
fn shared_file_page_present(identity: SharedFileIdentity, offset: u64, generation: u64) -> bool {
    let pages = SHARED_FILE_PAGES.lock();
    let key = SharedFilePages::key(identity, offset);
    let Some(&phys) = pages.by_file.get(&key) else {
        return false;
    };
    let Some(page) = pages.by_phys.get(&phys) else {
        return false;
    };
    shared_page_matches_ops(page, identity) && shared_page_authoritative(page, Some(generation))
}

/// Populate the shared page cache for `[offset, offset + len)` of a
/// generic-fallback file without mapping anything: the `readahead(2)` /
/// `MADV_WILLNEED` primitive (#731). Each missing page is filled by the
/// fault path's own machinery — [`load_file_demand_page`] then
/// [`publish_shared_file_pages`] — so a populated page is
/// indistinguishable from a fault-filled one: same EOF clamping (the
/// final partial page is filled exactly as a fault fills it, nothing is
/// loaded at or past `i_size`), same generation stamp, same
/// `note_file_written` fold and invalidation afterwards. A page already
/// present is never reloaded or overwritten, and population never
/// dirties anything.
///
/// Retention is inherited from the cache discipline, not reinvented:
/// only a filesystem that opted into a cache generation can keep an
/// idle populated page (see [`should_retire_idle_shared_page`]), so
/// files without one — and direct `mmap_fault` providers, whose pages
/// are provider-owned and never consult this cache — are deliberate
/// no-ops. Advisory throughout: the first fill error stops the scan
/// and is not reported, mirroring Linux `page_cache_ra`, which treats
/// readahead I/O failure as "the fault will surface it later". Returns
/// the number of pages newly populated.
///
/// Locking mirrors [`demand_frame`]: no cache or owner lock is held
/// across the fill I/O (`load_file_demand_page` may park in
/// `poll_io_to_completion`); the cache lock is taken only inside the
/// presence check and the publication, in the fault path's order.
pub(crate) fn populate_file_cache(ops: &Arc<dyn FileOps>, offset: u64, len: u64) -> u64 {
    if len == 0 || ops.supports_mmap_fault() {
        return 0;
    }
    // Before any read: see `publish_shared_file_pages_checked`.
    let changes = writeback::content_changes(ops.mmap_backing_identity());
    let Some(generation) = ops.mmap_cache_generation() else {
        return 0;
    };
    let size = ops.stat().size;
    let first = offset & !0xFFF;
    let end = offset.saturating_add(len).min(size);
    if end <= first {
        return 0;
    }
    let identity = shared_file_identity(ops.as_ref());
    let mut populated = 0u64;
    let mut page = first;
    while page < end {
        if !shared_file_page_present(identity, page, generation) {
            let mut candidates = Vec::new();
            if candidates.try_reserve_exact(1).is_err() {
                break;
            }
            let candidate = match crate::handlers::load_file_demand_page(
                ops,
                page,
                narf_memory::alloc_cache_frame,
            ) {
                Ok(frame) => frame,
                Err(_) => break,
            };
            candidates.push(candidate);
            // Advisory: a fill that raced a change to the file is dropped,
            // not published, and population stops there.
            let Some((_phys, publication)) = publish_shared_file_pages_checked(
                ops,
                page,
                candidates,
                Some(generation),
                Some(changes),
            ) else {
                break;
            };
            publication.commit();
            populated += 1;
        }
        page += 4096;
    }
    populated
}

/// Populate the cache behind the generic-fallback shared owners that
/// cover `[base, base + len)` of an address space — the `MADV_WILLNEED`
/// walk. The owner bucket lock is dropped after snapshotting the
/// covering owners (Arc clones only, no FileOps calls under the lock),
/// and each owner's intersection is populated through
/// [`populate_file_cache`], clamped per owner to its mapping and, inside
/// the primitive, to the file's current `i_size`. Private mappings are
/// skipped (their faults copy through `load_file_demand_page` directly
/// and never consult this cache) and so are direct-provider owners
/// (no writeback state); anonymous ranges have no owner and are a no-op. What a file of
/// shared memory has in swap is read into the swap cache (`shmem_swapin_range`).
pub(crate) fn populate_mapped_range(address_space_id: u64, base: u64, len: u64) {
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return;
    };
    let owners: Vec<(u64, u64, u64, bool, Arc<dyn FileOps>)> = {
        let owners = bucket.lock();
        owners
            .iter()
            .map(|mapping| {
                (
                    mapping.base,
                    mapping.len,
                    mapping.file_offset,
                    mapping.writeback.is_some() && !mapping.private_copy,
                    Arc::clone(&mapping.ops),
                )
            })
            .collect()
    };
    let end = base.saturating_add(len);
    for (owner_base, owner_len, file_offset, cached, ops) in owners {
        let start = base.max(owner_base);
        let stop = end.min(owner_base.saturating_add(owner_len));
        if start >= stop {
            continue;
        }
        let offset = file_offset + (start - owner_base);
        if cached {
            populate_file_cache(&ops, offset, stop - start);
        } else if ops.is_shmem() {
            let _ = crate::handlers::poll_blocking(ops.read_ahead(offset, stop - start, 0));
        }
    }
}

/// One recorded batch (#737 step 2): a VA range `MADV_WILLNEED` advised,
/// remembered so a later fault inside it can page the whole batch back
/// in as one bulk operation instead of the fixed fault-around window.
struct AdviceRecord {
    base: u64,
    len: u64,
    /// The file the range was advised against. Advisory identity only:
    /// the fault-side lookup re-resolves the *current* owner row and
    /// requires it to be this same file before any batch is driven, so
    /// a record can never name a mapping that has since been replaced.
    /// (Linux has no such record — `mm/madvise.c` readaheads and
    /// forgets; NARF's batch API asks for the batch to be named again
    /// at fault time, so it is recorded. The `Arc` is dropped with the
    /// record, which is short-lived and capped — see below.)
    ops: Arc<dyn FileOps>,
}

/// Recorded batches per address space, sharded exactly like the
/// mapping-owner buckets: the two tables describe the same mappings,
/// so they share a lifetime discipline — a space's records are dropped
/// with its owner bucket at teardown ([`drop_address_space`]) and are
/// deliberately not inherited by `fork` ([`fork_address_space`]): a
/// batch is one task's stated intent about *its* upcoming scan, the
/// child re-derives it with its own first fault's window, and not
/// inheriting keeps a parent's records from installing pages in a
/// space that never asked for them.
///
/// The store is metadata-only — VAs plus the advised file's identity;
/// it holds no frames and pins no pages. Records go stale the same way
/// mappings change: `munmap`/`mremap` (the punch path), mapping
/// replacement, `mprotect`, and file truncate all scrub or trim them
/// at the moment the mapping state changes (see the call sites), and
/// whatever those miss, the fault-side current-owner re-check makes
/// inert. The per-space cap keeps a pathological advise loop from
/// growing kernel memory: at the cap the oldest records are dropped —
/// the only cost is falling back to the fault-around window.
type AdviceRecords = Arc<IrqSafeSpinLock<Vec<AdviceRecord>>>;

const ADVICE_RECORD_SHARDS: usize = 64;
/// Most batches one address space may hold at once.
const MAX_ADVICE_RECORDS: usize = 8;

#[repr(align(64))]
struct AdviceRecordShard {
    buckets: IrqSafeSpinLock<BTreeMap<u64, AdviceRecords>>,
}

impl AdviceRecordShard {
    const fn new() -> Self {
        Self {
            buckets: IrqSafeSpinLock::new(BTreeMap::new()),
        }
    }
}

static ADVICE_RECORD_BUCKETS: [AdviceRecordShard; ADVICE_RECORD_SHARDS] =
    [const { AdviceRecordShard::new() }; ADVICE_RECORD_SHARDS];

#[inline]
fn advice_record_shard(address_space_id: u64) -> &'static AdviceRecordShard {
    &ADVICE_RECORD_BUCKETS[address_space_id as usize & (ADVICE_RECORD_SHARDS - 1)]
}

fn advice_records(address_space_id: u64) -> AdviceRecords {
    if let Some(existing) = existing_advice_records(address_space_id) {
        return existing;
    }
    let candidate = Arc::new(IrqSafeSpinLock::new(Vec::new()));
    let mut buckets = advice_record_shard(address_space_id).buckets.lock();
    Arc::clone(buckets.entry(address_space_id).or_insert_with(|| candidate))
}

fn existing_advice_records(address_space_id: u64) -> Option<AdviceRecords> {
    advice_record_shard(address_space_id)
        .buckets
        .lock()
        .get(&address_space_id)
        .map(Arc::clone)
}

fn drop_advice_records(address_space_id: u64) {
    let retired = advice_record_shard(address_space_id)
        .buckets
        .lock()
        .remove(&address_space_id);
    drop(retired);
}

/// Insert one batch record, merging it with any same-file record it
/// overlaps or abuts (an advise walk over consecutive VMAs, or a
/// re-advise of a growing range, stays one batch). Runs under the
/// record lock; allocation failure simply declines to record — the
/// advise itself already succeeded, and an unrecorded batch costs only
/// the window fallback at fault time.
fn insert_advice_record(records: &mut Vec<AdviceRecord>, mut record: AdviceRecord) {
    let mut index = 0;
    while index < records.len() {
        let existing = &records[index];
        let existing_end = existing.base.saturating_add(existing.len);
        let record_end = record.base.saturating_add(record.len);
        if Arc::ptr_eq(&existing.ops, &record.ops)
            && existing.base <= record_end
            && record.base <= existing_end
        {
            record.base = record.base.min(existing.base);
            record.len = record_end.max(existing_end) - record.base;
            records.swap_remove(index);
        } else {
            index += 1;
        }
    }
    push_advice_record(records, record);
}

// Splitting an existing record must obey the same bound as a new advise.
// Losing advisory metadata only selects the ordinary fault-around path.
fn push_advice_record(records: &mut Vec<AdviceRecord>, record: AdviceRecord) {
    if records.len() >= MAX_ADVICE_RECORDS {
        records.remove(0);
    }
    if records.try_reserve(1).is_ok() {
        records.push(record);
    }
}

/// Record the batches behind a `MADV_WILLNEED` of `[base, base + len)`:
/// one record per generic-fallback shared owner row the range covers
/// — exactly the rows [`populate_mapped_range`] populates. Rows of any
/// other kind (direct-provider, private, anonymous) serve their pages
/// without the shared cache and have no bulk restore to record.
pub(crate) fn record_advice_range(address_space_id: u64, base: u64, len: u64) {
    let end = base.saturating_add(len);
    if end <= base {
        return;
    }
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return;
    };
    let intersections: Vec<(u64, u64, Arc<dyn FileOps>)> = {
        let owners = bucket.lock();
        owners
            .iter()
            .filter(|mapping| mapping.writeback.is_some() && !mapping.private_copy)
            .filter_map(|mapping| {
                let start = base.max(mapping.base);
                let stop = end.min(mapping.base.saturating_add(mapping.len));
                (start < stop).then(|| (start, stop - start, Arc::clone(&mapping.ops)))
            })
            .collect()
    };
    if intersections.is_empty() {
        return;
    }
    let records = advice_records(address_space_id);
    let mut records = records.lock();
    for (base, len, ops) in intersections {
        insert_advice_record(&mut records, AdviceRecord { base, len, ops });
    }
}

/// Drop every record this space holds over `[base, base + len)`,
/// splitting records the range cuts through. Called wherever the
/// mapping state changes under a recorded range — the punch path
/// (`munmap`, `mremap`, truncate's unmap), mapping replacement,
/// `mprotect`, a single-page owner retirement, and `fork` (for the
/// child, which inherits no batches) — so a record never describes
/// mappings that no longer exist in that shape. Whatever a scrub
/// misses, the fault-side current-owner re-check makes inert: a record
/// can only ever widen a fault into pages a single fault at the same
/// address would serve identically.
pub(crate) fn scrub_advice_range(address_space_id: u64, base: u64, len: u64) {
    let Some(records) = existing_advice_records(address_space_id) else {
        return;
    };
    let end = base.saturating_add(len);
    let mut records = records.lock();
    let old = core::mem::take(&mut *records);
    for record in old {
        let record_end = record.base.saturating_add(record.len);
        if record_end <= base || record.base >= end {
            push_advice_record(&mut records, record);
            continue;
        }
        if record.base < base {
            push_advice_record(
                &mut records,
                AdviceRecord {
                    base: record.base,
                    len: base - record.base,
                    ops: Arc::clone(&record.ops),
                },
            );
        }
        if record_end > end {
            push_advice_record(
                &mut records,
                AdviceRecord {
                    base: end,
                    len: record_end - end,
                    ops: record.ops,
                },
            );
        }
    }
}

/// Drop every record in every address space against the file
/// `identity` names (`FileOps::mmap_backing_identity` — the same key
/// [`truncate_file_mappings`] matches owners by, so a filesystem
/// whose opens are separate objects still trims every record for the
/// inode): a truncate may have shrunk the file under any process's
/// recorded batch, and the record store is VA-only, so the per-file
/// trim drops the file's records wholesale. A batch whose pages moved
/// past EOF is never served stale besides (the restore clamps to the
/// *current* `i_size` before driving the batch) — this trim is the
/// prompt half of the invalidation discipline, the clamp is the
/// guarantee.
fn trim_advice_records_for_file(identity: usize) {
    for shard in &ADVICE_RECORD_BUCKETS {
        let spaces: Vec<AdviceRecords> = shard.buckets.lock().values().map(Arc::clone).collect();
        for records in spaces {
            records
                .lock()
                .retain(|record| record.ops.mmap_backing_identity() != identity);
        }
    }
}

/// If a fault at `fault_page` in `address_space_id` lands inside a
/// recorded batch, restore the whole batch: consume the record and
/// install the current owner's extent of it as ONE
/// `AddressSpace::demand_alloc_range` batch (#737 step 2), returning
/// `true`. Returns `false` when no batch covers the fault or the
/// restore is declined, so the caller falls back to the fixed
/// fault-around window. Consumption is on attempt: a covering
/// record is removed the moment it is found, before the owner
/// re-check below, so a decline past that point (owner row gone or
/// replaced, file shrunk past the fault) has still consumed it —
/// the record was stale, and leaving it would only re-decline on
/// every later fault in the range.
///
/// The extent is re-derived against the *current* mapping state, not
/// the record's memory of it: the owner row serving the faulting page
/// must still be the recorded file's generic-fallback shared row, and
/// the batch is clamped to that row and to the file's current
/// `i_size`, exactly as [`fault_around`] clamps its window. A stale
/// record therefore installs nothing a single fault at the same
/// address would not serve — the batch changes *how many* pages are
/// installed, never *which* bytes any page serves. Consumption is
/// once-only: the first fault in a batch pays for the restore, and
/// later faults in the same range take the ordinary window path (the
/// pages are installed by then anyway). The batch skips the faulting
/// page itself (its ticket is held by the fault that triggered this)
/// and is advisory throughout, like the window.
///
/// As in [`fault_around`], installation needs the faulting space's
/// root live on this CPU, so a ptrace-remote fault keeps single-page
/// service and leaves the record for the tracee's own faults.
fn restore_recorded_batch(address_space_id: u64, fault_page: u64) -> bool {
    let Some(aspace) = crate::handlers::active_user_as() else {
        return false;
    };
    if aspace.identity() != address_space_id {
        return false;
    }
    let Some(records) = existing_advice_records(address_space_id) else {
        return false;
    };
    // Find-and-remove under ONE lock acquisition: the fault hook is
    // invoked with no lock held, so a concurrent fault in this space
    // — or a madvise/munmap/mprotect scrub from another CPU — can
    // mutate this Vec at any moment. An index computed under an
    // earlier acquisition could name a different record by the time
    // it is used, or fall out of bounds and panic in `Vec::remove`
    // on the fault path.
    let record = {
        let mut records = records.lock();
        let Some(index) = records
            .iter()
            .position(|record| fault_page >= record.base && fault_page - record.base < record.len)
        else {
            return false;
        };
        records.remove(index)
    };
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return false;
    };
    let (first_va, owner_base, owner_end, file_offset, ops) = {
        let owners = bucket.lock();
        let Some(owner) = find_owner(&owners, fault_page).filter(|mapping| {
            mapping.writeback.is_some()
                && !mapping.private_copy
                && Arc::ptr_eq(&mapping.ops, &record.ops)
        }) else {
            return false;
        };
        (
            record.base.max(owner.base),
            owner.base,
            owner.base.saturating_add(owner.len),
            owner.file_offset,
            Arc::clone(&owner.ops),
        )
    };
    // FileOps::stat may enter the filesystem or block. The owner snapshot
    // pins the file, so no IRQ-safe mapping lock is needed around that call.
    let size = ops.stat().size;
    if size <= file_offset {
        return false;
    }
    let owner_pages = (size - file_offset).div_ceil(4096);
    let stop = record
        .base
        .saturating_add(record.len)
        .min(owner_end)
        .min(owner_base.saturating_add(owner_pages.saturating_mul(4096)));
    if stop <= first_va {
        return false;
    }
    let pages = (stop - first_va) / 4096;
    if pages == 0 {
        return false;
    }
    // SAFETY: `aspace` is the space active on this CPU (identity
    // checked above) inside its own page fault, so its root is the
    // live one and paging is enabled — the batch's contract, as in
    // `fault_around`. The result is advisory and discarded by design.
    let _ = unsafe { aspace.demand_alloc_range(narf_memory::VirtAddr::new(first_va), pages) };
    true
}

/// Why a strict population — `MADV_POPULATE_READ` /
/// `MADV_POPULATE_WRITE` — did not complete, by what `madvise_populate` makes
/// of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PopulateError {
    /// `EINVAL`: the mapping does not allow the access, or is a device's.
    Invalid,
    /// `ENOMEM`: no mapping, or no memory.
    NoMemory,
    /// `EFAULT`: an access would be a SIGBUS or a SIGSEGV.
    Fault,
    /// `EINTR`: the task was killed.
    Killed,
}

/// The owner-table class of one page, for the strict populate walk.
/// Only three shapes can appear behind a `FILE_DEMAND` region: a
/// generic-fallback or private-copy file (a fault fills it from the
/// file), a direct provider whose backing is RAM (a fault fills it
/// through the provider), and a direct provider aliasing device
/// memory — the `VM_IO` / `VM_PFNMAP` analogue, which Linux refuses
/// to populate with `EINVAL`.
enum OwnerClass {
    /// No file owner covers the page (anonymous, or an ownerless
    /// region whose pages the batch claim will simply refuse).
    None,
    File,
    Provider,
    Device,
}

fn classify_owner(address_space_id: u64, page: u64) -> OwnerClass {
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return OwnerClass::None;
    };
    // Snapshot under the lock; the one trait call happens after it
    // drops, as everywhere else in this file (`mmap_is_ram` is a
    // constant leaf getter, but the discipline costs nothing).
    let snapshot = {
        let owners = bucket.lock();
        find_owner(&owners, page).map(|owner| {
            (
                owner.private_copy,
                owner.writeback.is_some(),
                Arc::clone(&owner.ops),
            )
        })
    };
    let Some((private_copy, has_writeback, ops)) = snapshot else {
        return OwnerClass::None;
    };
    if private_copy || has_writeback {
        return OwnerClass::File;
    }
    // A direct provider: its fault path serves pages itself. RAM
    // backing (memfs-class) is populatable exactly like a file;
    // device backing is not page-table populatable at all.
    if ops.mmap_is_ram() {
        OwnerClass::Provider
    } else {
        OwnerClass::Device
    }
}

/// The man page's permission rule for one segment: `POPULATE_READ`
/// cannot be applied to a mapping without read permission,
/// `POPULATE_WRITE` not to one without write permission, and a
/// `PROT_NONE` segment has neither.
fn populate_perm_error(perms: RegionPerms, write: bool) -> Option<PopulateError> {
    if perms.prot_only().0 == 0 {
        return Some(PopulateError::Invalid);
    }
    if write {
        if !perms.contains(RegionPerms::WRITE) {
            return Some(PopulateError::Invalid);
        }
    } else if !perms.contains(RegionPerms::READ) {
        return Some(PopulateError::Invalid);
    }
    None
}

/// Resolve one backed COW page to its private writable copy — the
/// populate-write half of the COW contract. The batch claim skips
/// backed pages by design (a peer's leaf is that peer fault's
/// business), so a page left COW-shared by fork is *present* after
/// the batch yet not *writable*, and Linux's guarantee for
/// `MADV_POPULATE_WRITE` — if it succeeds, the pages were populated
/// writable once — is only met once the split has happened. This is
/// the same resolve the supervisor-write path uses
/// (`AddressSpace::user_page_writable_or_resolve`): split in place,
/// rewrite the leaf, report `false` only for a genuinely read-only
/// mapping, which a `WRITE` region never is.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn resolve_cow_page(aspace: &AddressSpace, va: u64) -> bool {
    // SAFETY: `aspace` is the caller's own space, live on this CPU in
    // syscall context (the `populate_range` contract); `va` is a
    // backed page of a COW region in it.
    unsafe { aspace.user_page_writable_or_resolve(VirtAddr::new(va)) }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
fn resolve_cow_page(_aspace: &AddressSpace, _va: u64) -> bool {
    // No kernel target outside x86_64/aarch64 exists today; report
    // the page unresolved (the caller fails the range with ENOMEM)
    // rather than claim a writability this build cannot establish.
    false
}

/// Pages populated between two looks at a pending kill.
const POPULATE_BATCH: u64 = 512 * 4096;

/// Fault in the missing pages of `[base, base + len)`, as far as that goes, until
/// the task is killed: the best-effort population of `mmap` (`mm_populate`).
/// Returns how many were installed.
///
/// The contract for `aspace` is that of [`populate_range`].
pub(crate) fn populate_quietly(aspace: &AddressSpace, base: u64, len: u64) -> usize {
    let mut installed = 0;
    let mut done = 0;
    while done < len && !crate::handlers::current_task_fatal_signal_pending() {
        let part = (len - done).min(POPULATE_BATCH);
        // SAFETY: the caller's own space, live on this CPU in syscall context.
        // A racing unmap or a refused page leaves the page lazy.
        installed +=
            unsafe { aspace.demand_alloc_range(VirtAddr::new(base + done), part.div_ceil(4096)) };
        done += part;
    }
    installed
}

/// Fault in the page at `va`, which a batch left out: it is in swap, there was
/// no memory for it, or it cannot be had. Waits for memory as an access would.
fn populate_page(aspace: &AddressSpace, va: u64) -> Result<(), PopulateError> {
    let mut waits = 0;
    loop {
        // SAFETY: the caller's own space, live on this CPU in syscall context.
        match unsafe { aspace.demand_alloc_page(VirtAddr::new(va)) } {
            Ok(()) => return Ok(()),
            Err(AddressSpaceError::ReclaimPressure(ticket))
                if narf_memory::reclaim::wait_to_retry(
                    narf_memory::FrameAllocError::ReservePressure(ticket),
                    waits,
                ) =>
            {
                waits += 1;
            }
            Err(AddressSpaceError::Bus | AddressSpaceError::GuardPage) => {
                return Err(PopulateError::Fault);
            }
            Err(_) => return Err(PopulateError::NoMemory),
        }
    }
}

/// Populate `[base, base + len)` of the caller's own address space —
/// the strict walk behind `MADV_POPULATE_READ` (`write == false`) and
/// `MADV_POPULATE_WRITE` (`write == true`), #741.
///
/// Where `MADV_WILLNEED` populates the *cache* and stops, POPULATE
/// must leave the pages *installed*: the successful return is the
/// caller's guarantee that the whole range can be touched without a
/// major fault. As in Linux (`madvise_populate` over
/// `faultin_page_range`), the range is worked off in address order, the
/// first page that cannot be populated ends the call with its error, and
/// a fatal signal ends it too. The pages before it stay populated.
///
/// Per mapping: the permission rule ([`populate_perm_error`]) and the
/// refusal of device memory. Then, [`POPULATE_BATCH`] at a time:
///
/// 1. **Install** the missing pages with one
///    [`AddressSpace::demand_alloc_range`] batch. It is advisory: it
///    reports a count, never an error, and skips backed, in-flight,
///    guarded and swapped pages.
/// 2. **Settle** every page: a guard page is an error, a page the batch
///    left out is faulted in on its own ([`populate_page`]), and for
///    `write` a backed page of a `COW` mapping is split to its private
///    writable copy ([`resolve_cow_page`]). `POPULATE_READ` leaves COW
///    sharing intact, as a read fault would.
///
/// # Safety contract
/// `aspace` must be the caller's own address space with its root live
/// on this CPU — the ordinary syscall context, the same contract
/// `sys_mmap`'s eager population and `mlock`'s population already
/// rely on when they drive the demand paths. It must never be a
/// ptrace tracee's space (that path keeps single-page service).
pub(crate) fn populate_range(
    aspace: &AddressSpace,
    base: u64,
    len: u64,
    write: bool,
) -> Result<(), PopulateError> {
    let address_space_id = aspace.identity();
    let end = base.saturating_add(len);
    let mut cur = base;
    while cur < end {
        let at = VirtAddr::new(cur);
        let Some(region) = aspace.mapping_at(at) else {
            // A hugetlb mapping has all its pages from the start; anything else
            // is a hole.
            let (Some(size), Some((perms, phys))) =
                (aspace.mapped_page_size(at), aspace.page_backing(at))
            else {
                return Err(PopulateError::NoMemory);
            };
            if let Some(error) = populate_perm_error(perms, write) {
                return Err(error);
            }
            if phys.raw() == 0 {
                return Err(PopulateError::NoMemory);
            }
            if crate::handlers::current_task_fatal_signal_pending() {
                return Err(PopulateError::Killed);
            }
            cur = (cur & !(size - 1)).saturating_add(size);
            continue;
        };
        let perms = region.perms;
        let file = perms.contains(RegionPerms::FILE_DEMAND);
        // `__get_user_pages` under `FOLL_MADV_POPULATE`: a VMA
        // `check_vma_flags` refuses, `VM_IO | VM_PFNMAP` (a perf ring)
        // among them, is `EINVAL`.
        if gup_refused_at(address_space_id, cur) {
            return Err(PopulateError::Invalid);
        }
        if let Some(error) = populate_perm_error(perms, write) {
            return Err(error);
        }
        if file && matches!(classify_owner(address_space_id, cur), OwnerClass::Device) {
            return Err(PopulateError::Invalid);
        }
        let seg_end = end.min(region.base.as_u64().saturating_add(region.len));
        while cur < seg_end {
            if crate::handlers::current_task_fatal_signal_pending() {
                return Err(PopulateError::Killed);
            }
            let stop = seg_end.min(cur.saturating_add(POPULATE_BATCH));
            if file {
                // Bring the pages into the shared cache first, as
                // MADV_WILLNEED does, so that the batch finds them there
                // instead of reading them through the hook one by one.
                populate_mapped_range(address_space_id, cur, stop - cur);
            }
            account_populated(file, || {
                // SAFETY: the caller's own space, live on this CPU in
                // syscall context (see the contract above); the batch never
                // serves a faulting page and cannot fail the caller.
                unsafe {
                    aspace.demand_alloc_range(VirtAddr::new(cur), (stop - cur).div_ceil(4096))
                }
            });
            while cur < stop {
                let page = VirtAddr::new(cur);
                // First: a guarded page of a shared mapping keeps its frame.
                if aspace.is_guard_page(page) {
                    return Err(PopulateError::Fault);
                }
                if aspace
                    .page_backing(page)
                    .is_none_or(|(_, phys)| phys.raw() == 0)
                {
                    populate_page(aspace, cur)?;
                }
                if write && perms.contains(RegionPerms::COW) && !resolve_cow_page(aspace, cur) {
                    return Err(PopulateError::NoMemory);
                }
                cur = cur.saturating_add(4096);
            }
        }
    }
    Ok(())
}

/// Idle pages a fault replaced with a fresh read that differed from them
/// although they claimed to hold nothing the file did not (counted only
/// while [`writeback::checks_enabled`]).
pub(crate) static REPLACED_MISMATCHES: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

/// Coherence check (`narf.mapped_file_check=1`, always on in kernel-test
/// builds): an idle page a fault drops for a fresh filesystem read (its
/// generation is stale) must, if clean and not under writeback, equal that
/// read — every write(2) is folded into it and every truncate zeroes it. A
/// difference means one of the two holds bytes it should not, or the file
/// changed through a path that does not tell the cache.
fn check_replaced_page(stale: &SharedFilePage, candidate: PhysAddr, ino: u64) {
    if stale.dirty || stale.idle_dirty || stale.wb_pins != 0 || candidate.raw() == 0 {
        return;
    }
    // SAFETY: the cache lock is held, so the stale frame is allocated; the
    // candidate is the caller's own fresh frame; both are identity-mapped.
    let (old, new) = unsafe {
        (
            core::slice::from_raw_parts(stale.phys.kernel_ptr::<u8>(), 4096),
            core::slice::from_raw_parts(candidate.kernel_ptr::<u8>(), 4096),
        )
    };
    if let Some(first) = (0..4096).find(|i| old[*i] != new[*i]) {
        REPLACED_MISMATCHES.fetch_add(1, Ordering::Relaxed);
        let run = (first..4096).take_while(|i| old[*i] != new[*i]).count();
        use core::fmt::Write as _;
        let _ = writeln!(
            narf_console::Writer,
            "WB-INVARIANT dev {:#x} ino {ino}: clean idle page at {:#x} differs from a fresh \
             read: +{first} for {run} bytes (page {:#x}, file {:#x})",
            stale.identity.device,
            stale.offset,
            old[first],
            new[first],
        );
    }
}

/// Publish freshly loaded fallback pages into the process-independent file
/// page cache. A concurrent/overlapping mapper may already have published a
/// page; in that case use its physical page and return the unused allocation
/// to the frame allocator.
pub(crate) fn publish_shared_file_pages(
    ops: &Arc<dyn FileOps>,
    offset: u64,
    candidates: Vec<PhysAddr>,
    expected_generation: Option<u64>,
) -> (Vec<PhysAddr>, SharedFilePublication) {
    publish_shared_file_pages_checked(ops, offset, candidates, expected_generation, None)
        .expect("an unchecked publication always publishes")
}

/// Fills a fault reads again before giving up on a fresh one: a file
/// changed this often under one fault is published from the last read and
/// left to the change's own second invalidation pass.
const FRESH_FILL_ATTEMPTS: usize = 16;

/// [`publish_shared_file_pages`], refusing — given `changes_at_read`, the
/// [`writeback::content_changes`] count sampled before the candidates were
/// read — to make a candidate the cache's page if the file changed since:
/// its generation moved from `expected_generation`, or the count did (checked
/// under the cache lock, so a change counted after the check corrects the
/// page itself). The candidates may hold bytes a truncate or write has since
/// replaced, and that change's invalidation or fold has already run. Offsets the cache already holds a page for
/// are unaffected (that page is used). `None`: nothing was published, the
/// candidates were freed, and the caller reads again.
pub(crate) fn publish_shared_file_pages_checked(
    ops: &Arc<dyn FileOps>,
    offset: u64,
    candidates: Vec<PhysAddr>,
    expected_generation: Option<u64>,
    changes_at_read: Option<u64>,
) -> Option<(Vec<PhysAddr>, SharedFilePublication)> {
    writeback::register_shrinker();
    let mut rejected = Vec::with_capacity(candidates.len());
    let mut retired = Vec::new();
    let mut canonical = Vec::with_capacity(candidates.len());
    let cache_generation =
        expected_generation.filter(|generation| ops.mmap_cache_generation() == Some(*generation));
    let identity = shared_file_identity(ops.as_ref());
    // For the coherence check's report: read before the cache lock.
    let checks = writeback::checks_enabled();
    let ino = if checks { ops.ino() } else { 0 };
    // The file's size at publish time, read before the cache lock like
    // `cache_generation`: a fill the file shrank past has nothing left to
    // re-read, so the stale branch below publishes it instead of freeing
    // it (see there).
    let file_size = ops.stat().size;
    {
        let mut pages = SHARED_FILE_PAGES.lock();
        let stale_fill = changes_at_read.is_some_and(|changes| {
            (expected_generation.is_some() && cache_generation.is_none())
                || writeback::content_changes(identity.anchor) != changes
        });
        if stale_fill {
            let all_cached = (0..candidates.len()).all(|index| {
                let key = SharedFilePages::key(identity, offset + index as u64 * 4096);
                pages
                    .by_file
                    .get(&key)
                    .and_then(|phys| pages.by_phys.get(phys))
                    .is_some_and(|page| {
                        page.identity == identity
                            && (shared_page_authoritative(page, None)
                                || page.dirty
                                || page.idle_dirty
                                || page.wb_pins != 0)
                    })
            });
            // A stale fill is normally freed so the caller reads again —
            // but when the file shrank past every candidate offset while
            // the fill was in flight, there is nothing left to re-read:
            // the next attempt would fail the EOF check in
            // `load_file_demand_page` and turn a zap-cancelled fault into
            // a SIGBUS instead of the silent drop. Fall through to the
            // publish loop instead: the candidate is published as
            // canonical with `cache_generation` unset, so it is never
            // authoritative and never mapped — the zap revoked the
            // registration and cancelled the demand ticket, so finish
            // refuses it.
            if !all_cached && offset < file_size {
                drop(pages);
                for candidate in candidates {
                    if candidate.raw() != 0 {
                        narf_memory::free_frame(narf_memory::PhysFrame::new(candidate));
                    }
                }
                return None;
            }
        }
        for (index, candidate) in candidates.into_iter().enumerate() {
            let page_offset = offset
                .checked_add(index as u64 * 4096)
                .expect("validated mmap file offset overflowed");
            let key = SharedFilePages::key(identity, page_offset);
            // A cached page is the file's content: the fresh read is used
            // only where none is, or where the cached one is a clean,
            // unpinned page of an older generation (Linux `filemap_fault`
            // maps the folio already in the mapping; a dirty or writeback
            // folio is never replaced by a new read).
            let mut existing = pages.by_file.get(&key).copied().filter(|phys| {
                pages.by_phys.get(phys).is_some_and(|page| {
                    shared_page_matches_ops(page, identity)
                        && shared_page_authoritative(page, cache_generation)
                })
            });
            if existing.is_none() && pages.by_file.contains_key(&key) {
                let stale_phys = pages.by_file[&key];
                // A page that may hold bytes the file does not — stored and
                // not written, or being written — is the only copy of them.
                // Adopt it as canonical, refreshing its generation, rather
                // than replace it with a read of the file's older bytes.
                let adopt = pages.by_phys.get(&stale_phys).is_some_and(|page| {
                    page.identity == identity
                        && (page.dirty || page.idle_dirty || page.wb_pins != 0)
                });
                if adopt {
                    let page = pages
                        .by_phys
                        .get_mut(&stale_phys)
                        .expect("shared-file key points to no physical page");
                    page.cache_generation = cache_generation;
                    existing = Some(stale_phys);
                } else {
                    debug_assert!(pages
                        .by_phys
                        .get(&stale_phys)
                        .is_some_and(|stale| stale.mappings == 0 && stale.pending == 0));
                    // A fill read across a change to the file may be the stale side.
                    // A page published without a generation — a fill the file
                    // shrank past — carries no generation discipline, so its
                    // bytes cannot be compared against a fresh read: skip the
                    // check, or a later regrow reports a false WB-INVARIANT.
                    if checks && cache_generation.is_some() {
                        if let Some(stale) = pages
                            .by_phys
                            .get(&stale_phys)
                            .filter(|stale| stale.cache_generation.is_some())
                        {
                            check_replaced_page(stale, candidate, ino);
                        }
                    }
                    // `None` while a writeback batch still holds the frame;
                    // its last release frees it.
                    if let Some(stale) = pages.retire_phys(stale_phys) {
                        retired.push(stale);
                    }
                }
            }
            let phys = if let Some(phys) = existing {
                let phys = PhysAddr::new(phys);
                canonical.push(phys);
                if candidate.raw() != phys.raw() {
                    rejected.push(candidate);
                }
                phys
            } else {
                let phys = candidate.raw();
                assert!(
                    pages
                        .by_phys
                        .insert(
                            phys,
                            SharedFilePage {
                                ops: Arc::downgrade(ops),
                                identity,
                                offset: page_offset,
                                phys: candidate,
                                mappings: 0,
                                pending: 0,
                                cache_generation,
                                wb_pins: 0,
                                wb_seq: 0,
                                redirtied: false,
                                idle_dirty: false,
                                write_due: None,
                                past_eof_passes: 0,
                                dirty: false,
                                idle_clean: false,
                                counted: Default::default(),
                            },
                        )
                        .is_none(),
                    "shared-file physical page was already indexed"
                );
                assert!(
                    pages.by_file.insert(key, phys).is_none(),
                    "shared-file key was already indexed"
                );
                writeback::page_filter_add(identity);
                canonical.push(candidate);
                candidate
            };
            pages.page_held(phys.raw(), Some(ops));
            let page = pages
                .by_phys
                .get_mut(&phys.raw())
                .expect("shared-file key points to no physical page");
            retain_pending_shared_page(page);
        }
        // Bound the retained set while this publication already holds the
        // cache lock. Victims come off the idle-clean list — one list
        // operation each — so a publication costs the same however large
        // the cache is. Pages that may be dirty are not on that list: they
        // leave only through writeback.
        while pages.idle_clean.len() > MAX_RETAINED_SHARED_FILE_PAGES {
            let Some(victim) = pages.idle_clean.iter().next().copied() else {
                break;
            };
            writeback::EVICTIONS.fetch_add(1, Ordering::Relaxed);
            // Unlisted whether or not its frame can be freed yet.
            if let Some(evicted) = pages.retire_phys(victim) {
                retired.push(evicted);
            }
        }
    }
    for phys in rejected.into_iter().chain(retired) {
        if phys.raw() != 0 {
            narf_memory::free_frame(narf_memory::PhysFrame::new(phys));
        }
    }
    let receipt = SharedFilePublication {
        phys: canonical.clone(),
        active: true,
    };
    Some((canonical, receipt))
}

/// Memory's `RegionPerms::SHARED` hooks call these to tie each mapped alias to
/// the fallback page cache's lifetime. Return false for non-file-cache pages
/// so the System V shared-memory registry can handle them instead.
pub(crate) fn retain_shared_file_page(phys: u64) -> bool {
    retain_page(phys, false)
}

/// [`retain_shared_file_page`] for a mapping that can store to the file: a
/// shared mapping of a descriptor open for writing. From here on writeback
/// has to look at the page; nothing else ever compares its bytes.
pub(crate) fn retain_shared_file_page_writable(phys: u64) -> bool {
    retain_page(phys, true)
}

/// A frame a file-cache mapping maps that the cache does not index. Linux
/// has no such thing — every page a shared file mapping maps is in the page
/// cache — and here it is an invariant violation, reported when found. It is
/// made safe rather than silent: the frame is never freed while it may be
/// mapped, its PTEs are installed read-only so a store to it faults, and
/// the fault puts a page the cache lost back where it was.
struct Ghost {
    /// The record of a page removed from the index while mapped, if that is
    /// how it arose; `None` for a frame the cache never knew.
    page: Option<SharedFilePage>,
    /// Mapping holds the cache has seen for it.
    holds: usize,
    /// A store to it has been reported; its PTEs may be writable again.
    notified: bool,
}

/// Lock order: the cache lock, then this one.
static GHOSTS: IrqSafeSpinLock<BTreeMap<u64, Ghost>> = IrqSafeSpinLock::new(BTreeMap::new());

/// Violations found: kernel tests and `/proc` readers can see them.
pub(crate) static GHOST_REPORTS: core::sync::atomic::AtomicUsize =
    core::sync::atomic::AtomicUsize::new(0);

fn report_ghost(what: &str, phys: u64, page: Option<&SharedFilePage>) {
    let seen = GHOST_REPORTS.fetch_add(1, Ordering::Relaxed);
    // Each is a bug; the first few say enough.
    if seen < 64 {
        use core::fmt::Write as _;
        let (device, offset) =
            page.map_or((0, u64::MAX), |page| (page.identity.device, page.offset));
        let _ = writeln!(
            narf_console::Writer,
            "MAPPED-FILE-INVARIANT {what}: frame {phys:#x} dev {device:#x} offset {offset:#x}"
        );
    }
}

/// Called under the cache lock with a page just removed from the index
/// while mappings still held it.
fn ghost_removed_while_mapped(page: SharedFilePage) {
    let phys = page.phys.raw();
    report_ghost(
        "page removed from the cache while mapped",
        phys,
        Some(&page),
    );
    let holds = page.mappings;
    GHOSTS.lock().insert(
        phys,
        Ghost {
            page: Some(page),
            holds,
            notified: false,
        },
    );
}

/// The last owner memory asks to retain a `SHARED | EXTERNAL_REFS` frame
/// (after the relocation aliases, mapped folios and System V segments
/// declined it): a cache page, a ghost the cache already tracks, or a frame
/// whose lifetime its mapping's own owner keeps — device apertures, XDP
/// UMEM, direct `mmap_fault` providers — which is none of the cache's
/// business. Only a page the cache itself lost while mapped is a ghost:
/// an unknown frame cannot be told apart from those owners' here.
pub(crate) fn retain_external_unclaimed(phys: u64) -> bool {
    if retain_page(phys, false) {
        return true;
    }
    let mut ghosts = GHOSTS.lock();
    let Some(ghost) = ghosts.get_mut(&phys) else {
        return false;
    };
    ghost.holds = ghost.holds.saturating_add(1);
    true
}

/// The release twin of [`retain_external_unclaimed`]. A ghost frame is
/// never freed: no owner can say it is no longer in use.
pub(crate) fn release_external_unclaimed(phys: u64) -> bool {
    if release_shared_file_page(phys) {
        return true;
    }
    let mut ghosts = GHOSTS.lock();
    let Some(ghost) = ghosts.get_mut(&phys) else {
        return false;
    };
    ghost.holds = ghost.holds.saturating_sub(1);
    if ghost.holds == 0 {
        ghosts.remove(&phys);
    }
    true
}

fn retain_page(phys: u64, writable: bool) -> bool {
    let mut pages = SHARED_FILE_PAGES.lock();
    if !pages.by_phys.contains_key(&phys) {
        return false;
    }
    pages.page_held(phys, None);
    let page = pages
        .by_phys
        .get_mut(&phys)
        .expect("shared-file page present under the cache lock");
    page.mappings = page
        .mappings
        .checked_add(1)
        .expect("shared-file mapping hold overflow");
    page.count();
    // Dirtiness is recorded by the write-notify fault, not by who maps it.
    let _ = writable;
    true
}

/// The pages of files that are dirty or being written, and the pages written since
/// boot, of this cache and of the filesystems' own ones. Reclaim before an OOM kill
/// goes by them.
pub(crate) fn unwritten_pages() -> (usize, u64) {
    use narf_filesystem::writeback::{node_page_state_snapshot, NodeStat};

    let (unwritten, written) = writeback::unwritten();
    let on_its_way = node_page_state_snapshot(NodeStat::FileDirty)
        .saturating_add(node_page_state_snapshot(NodeStat::Writeback));
    (
        unwritten.saturating_add(on_its_way as usize),
        written.wrapping_add(node_page_state_snapshot(NodeStat::Written)),
    )
}

/// `/proc/meminfo`'s figures for the cache. Counts are O(1); a cache lock
/// held elsewhere reads as zero rather than waiting.
pub(crate) fn page_cache_stats() -> narf_filesystem::procfs::PageCacheStats {
    // A B-tree entry costs its key and value plus about a third again of
    // node overhead.
    fn entry<K, V>() -> u64 {
        ((core::mem::size_of::<K>() + core::mem::size_of::<V>()) * 4 / 3) as u64
    }
    let Some(pages) = SHARED_FILE_PAGES.try_lock() else {
        return narf_filesystem::procfs::PageCacheStats::default();
    };
    let cached = pages.by_phys.len() as u64;
    let record_bytes = cached * (entry::<u64, SharedFilePage>() + entry::<SharedFileKey, u64>())
        + pages.files.len() as u64
            * (entry::<SharedFileIdentity, FileSlot>()
                + core::mem::size_of::<writeback::CachedFile>() as u64)
        + (pages.idle_dirty.len() + pages.idle_clean.len()) as u64 * entry::<SharedFileKey, ()>();
    narf_filesystem::procfs::PageCacheStats {
        pages: cached,
        unwritten_unmapped: pages.idle_dirty.len() as u64,
        record_bytes,
    }
}

/// memory's `write_enabled` hook: may a writable shared mapping's PTE for
/// `phys` carry the write bit? Only once the page is recorded dirty — until
/// then the first store must fault and be recorded. A frame that is not a
/// cache page is not this cache's to restrict.
pub(crate) fn shared_page_write_enabled(phys: u64) -> bool {
    // A folio of a filesystem's own page cache (a direct-provider mapping):
    // that cache records its dirty state and writes it back.
    if let Some(dirty) = narf_filesystem::page_cache::mapped_folio_write_enabled(phys) {
        return dirty;
    }
    let pages = SHARED_FILE_PAGES.lock();
    if let Some(page) = pages.by_phys.get(&phys) {
        return page.dirty;
    }
    // Not a cache page: another owner's frame (writable as before), or a
    // frame a file-cache mapping should never map — read-only until a store
    // to it has been seen, so none goes unnoticed.
    GHOSTS.lock().get(&phys).is_none_or(|ghost| ghost.notified)
}

/// memory's `write_notify` hook: a store hit the read-only PTE of cache
/// page `phys` in a writable shared mapping (Linux `page_mkwrite` →
/// `folio_mark_dirty`). Record it; the fault path then makes the PTE
/// writable. A batch holding the page has an image from before this store,
/// so the page is written again after it.
pub(crate) fn shared_page_write_fault(phys: u64) -> bool {
    if narf_filesystem::page_cache::mapped_folio_write_fault(phys) {
        return true;
    }
    let mut pages = SHARED_FILE_PAGES.lock();
    if !pages.by_phys.contains_key(&phys) {
        return ghost_write_fault(&mut pages, phys);
    }
    let Some(page) = pages.by_phys.get_mut(&phys) else {
        return false;
    };
    page.dirty = true;
    page.count();
    if page.wb_pins != 0 {
        page.redirtied = true;
    }
    true
}

/// A store hit a ghost frame (see [`Ghost`]). A page the cache lost while
/// mapped goes back into the index, dirty, if its place is still free, so
/// the store reaches the file; otherwise the violation is reported and the
/// store allowed. Called with the cache lock held.
fn ghost_write_fault(pages: &mut SharedFilePages, phys: u64) -> bool {
    let mut ghosts = GHOSTS.lock();
    let Some(ghost) = ghosts.get_mut(&phys) else {
        return false;
    };
    let free_slot = ghost.page.as_ref().is_some_and(|page| {
        !pages
            .by_file
            .contains_key(&SharedFilePages::key(page.identity, page.offset))
    });
    if !free_slot {
        if !ghost.notified {
            report_ghost(
                "a store to a frame the cache does not index",
                phys,
                ghost.page.as_ref(),
            );
        }
        ghost.notified = true;
        return true;
    }
    let holds = ghost.holds;
    let Some(mut page) = ghosts.remove(&phys).and_then(|ghost| ghost.page) else {
        return false;
    };
    drop(ghosts);
    report_ghost(
        "re-inserting a page the cache lost while mapped",
        phys,
        Some(&page),
    );
    page.mappings = holds;
    page.pending = 0;
    page.wb_pins = 0;
    page.dirty = true;
    page.idle_dirty = false;
    page.idle_clean = false;
    page.count();
    let identity = page.identity;
    let key = SharedFilePages::key(identity, page.offset);
    let owner = page.ops.clone();
    pages.by_phys.insert(phys, page);
    pages.by_file.insert(key, phys);
    writeback::page_filter_add(identity);
    if let Some(slot) = pages.ensure_slot(identity, || owner.upgrade()) {
        slot.held = slot.held.saturating_add(holds);
    }
    true
}

/// The last unmap of a page neither writes it nor drops it. A dirty page
/// stays in the cache, listed for the writeback task and owned by its
/// file's entry; this path — `munmap`, `exit_mmap`, the old image of an
/// `execve` — does no I/O and waits for nothing (Linux `zap_pte_range` only
/// transfers the PTE dirty bit to the folio).
pub(crate) fn release_shared_file_page(phys: u64) -> bool {
    let IdleOutcome { frames, slot } = {
        let mut pages = SHARED_FILE_PAGES.lock();
        let Some(page) = pages.by_phys.get_mut(&phys) else {
            return false;
        };
        assert!(page.mappings != 0, "shared-file mapping hold underflow");
        page.mappings -= 1;
        page.count();
        if page.mappings != 0 || page.pending != 0 {
            return true;
        }
        pages.page_idle(phys)
    };
    // This is memory's release hook, called under its VMA and shared-mapping
    // transactions: an entry that may hold the last reference to its file
    // is parked, never dropped here.
    if let Some(slot) = slot {
        defer_slot(slot);
    }
    for frame in frames.into_iter().flatten() {
        narf_memory::free_frame(narf_memory::PhysFrame::new(frame));
    }
    true
}

fn register(
    address_space_id: u64,
    base: u64,
    len: u64,
    file_offset: u64,
    ops: Arc<dyn FileOps>,
    lifetime: Option<Arc<dyn MmapLifetime>>,
    writeback: Option<FileWriteback>,
) {
    let futex_identity = Some(SharedFutexIdentity::of(ops.as_ref()));
    let mapper = FileMapper::new(ops.as_ref(), address_space_id);
    let owner_bucket = mapping_owners(address_space_id);
    let mut owners = owner_bucket.lock_mut();
    insert_owner_sorted(
        &mut owners,
        MappingOwner {
            mapper,
            base,
            len,
            file_offset,
            ops,
            futex_identity,
            lifetime,
            private_copy: false,
            writeback,
            // Not an ELF segment: no `padzero` window.
            zero_from: None,
            file: None,
            provenance: None,
            pfn: None,
            vm_flags: narf_filesystem::MmapVmFlags::default(),
            madvise: 0,
        },
    );
}

#[cfg(any(target_arch = "x86_64", feature = "native-ring"))]
pub(crate) fn unmap_current(base: u64) {
    if let Some(address_space_id) = current_address_space_id() {
        if let Some(owners) = existing_mapping_owners(address_space_id) {
            let retired = {
                let mut owners = owners.lock_mut();
                let index = owners.iter().position(|mapping| mapping.base == base);
                index.map(|index| owners.remove(index))
            };
            let retired_len = retired.as_ref().map_or(0, |mapping| mapping.len);
            // Without the lock: see `release_retired`.
            drop(retired);
            if retired_len != 0 {
                scrub_advice_range(address_space_id, base, retired_len);
            }
        }
    }
}

/// Mirror `AddressSpace::punch_fixed` splitting for an explicit address-space
/// identity. Syscall paths use `publish_current_punch` so VMA and owner
/// publication remain one transaction; this form supports lifecycle tests.
fn punch(address_space_id: u64, base: u64, len: u64) {
    let Some(owner_bucket) = existing_mapping_owners(address_space_id) else {
        return;
    };
    punch_locked(&mut owner_bucket.lock_mut(), base, len);
    release_retired(address_space_id);
}

/// Fallibly clone every file-owner slice intersecting the remap source. The
/// returned rows are rebased at `new_addr` but remain unpublished until memory
/// reports success. Holes are intentional: anonymous shared portions have no
/// file-owner row and are owned entirely by the memory/shared-frame layer.
fn prepare_aliases_locked(
    owners: &[MappingOwner],
    old_addr: u64,
    new_addr: u64,
    len: u64,
) -> Result<Vec<MappingOwner>, AddressSpaceError> {
    let old_end = old_addr
        .checked_add(len)
        .ok_or(AddressSpaceError::OutOfRange)?;
    let new_end = new_addr
        .checked_add(len)
        .ok_or(AddressSpaceError::OutOfRange)?;
    let count = owners
        .iter()
        .filter(|mapping| {
            mapping
                .base
                .checked_add(mapping.len)
                .is_some_and(|end| mapping.base < old_end && old_addr < end)
        })
        .count();
    let mut aliases = Vec::new();
    aliases
        .try_reserve_exact(count)
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
    for mapping in owners {
        let Some(mapping_end) = mapping.base.checked_add(mapping.len) else {
            continue;
        };
        let source_base = mapping.base.max(old_addr);
        let source_end = mapping_end.min(old_end);
        if source_base >= source_end {
            continue;
        }
        let source_offset = source_base - mapping.base;
        let alias_offset = source_base - old_addr;
        let alias_base = new_addr
            .checked_add(alias_offset)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let alias_len = source_end - source_base;
        let file_offset = mapping
            .file_offset
            .checked_add(source_offset)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let writeback = if let Some(original) = mapping.writeback.as_ref() {
            if source_offset & 0xfff != 0 || alias_len & 0xfff != 0 {
                return Err(AddressSpaceError::AlignmentMismatch);
            }
            let first = usize::try_from(source_offset >> 12)
                .map_err(|_| AddressSpaceError::AllocationFailed)?;
            let pages = usize::try_from(alias_len >> 12)
                .map_err(|_| AddressSpaceError::AllocationFailed)?;
            let phys = clone_writeback_window(&original.phys, first, pages)?;
            Some(FileWriteback {
                offset: original
                    .offset
                    .checked_add(source_offset)
                    .ok_or(AddressSpaceError::OutOfRange)?,
                phys,
            })
        } else {
            None
        };
        aliases.push(MappingOwner {
            base: alias_base,
            len: alias_len,
            file_offset,
            mapper: mapping.mapper.clone(),
            ops: Arc::clone(&mapping.ops),
            futex_identity: mapping.futex_identity,
            lifetime: mapping.lifetime.clone(),
            private_copy: mapping.private_copy,
            zero_from: mapping.zero_from,
            file: mapping.file.clone(),
            provenance: mapping.provenance.clone(),
            pfn: mapping.pfn,
            vm_flags: mapping.vm_flags,
            madvise: mapping.madvise,
            writeback,
        });
    }
    // A Region has exactly one backing kind. Once any file owner intersects
    // the source, owner rows must form one exact, non-overlapping partition of
    // the whole source range. Treating a hole as anonymous would publish a
    // FILE_DEMAND VMA whose fault hook has no owner; accepting overlap would
    // make fault lookup depend on Vec order and could select the wrong file.
    if !aliases.is_empty() {
        aliases.sort_unstable_by_key(|mapping| mapping.base);
        let mut cursor = new_addr;
        for alias in &aliases {
            if alias.base < cursor {
                return Err(AddressSpaceError::Overlap);
            }
            if alias.base > cursor {
                return Err(AddressSpaceError::Unmapped);
            }
            cursor = cursor
                .checked_add(alias.len)
                .ok_or(AddressSpaceError::OutOfRange)?;
        }
        if cursor != new_end {
            return Err(AddressSpaceError::Unmapped);
        }
    }
    Ok(aliases)
}

fn owner_range_intersects(owners: &[MappingOwner], base: u64, len: u64) -> bool {
    let Some(end) = base.checked_add(len) else {
        return false;
    };
    owners.iter().any(|mapping| {
        mapping
            .base
            .checked_add(mapping.len)
            .is_some_and(|mapping_end| mapping.base < end && base < mapping_end)
    })
}

/// Fallibly prepare the destination file-owner partition for an ordinary
/// move. If any file owner intersects the source, owner rows must cover the
/// entire old interval exactly. This is the file-owner equivalent of memory's
/// one-Region rule: accepting a hole would leave FILE_DEMAND faults without a
/// backing object after the move.
fn prepare_relocated_owners_locked(
    owners: &[MappingOwner],
    old_addr: u64,
    old_len: u64,
    new_addr: u64,
    new_len: u64,
) -> Result<Vec<MappingOwner>, AddressSpaceError> {
    let old_end = old_addr
        .checked_add(old_len)
        .ok_or(AddressSpaceError::OutOfRange)?;
    let kept_len = core::cmp::min(old_len, new_len);
    let kept_end = old_addr
        .checked_add(kept_len)
        .ok_or(AddressSpaceError::OutOfRange)?;
    let new_end = new_addr
        .checked_add(new_len)
        .ok_or(AddressSpaceError::OutOfRange)?;
    let count = owners
        .iter()
        .filter(|mapping| {
            mapping
                .base
                .checked_add(mapping.len)
                .is_some_and(|end| mapping.base < old_end && old_addr < end)
        })
        .count();
    if count == 0 {
        return Ok(Vec::new());
    }

    let mut source_ranges = Vec::new();
    source_ranges
        .try_reserve_exact(count)
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
    let mut destination = Vec::new();
    destination
        .try_reserve_exact(count)
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
    for mapping in owners {
        let Some(mapping_end) = mapping.base.checked_add(mapping.len) else {
            continue;
        };
        let source_base = mapping.base.max(old_addr);
        let source_end = mapping_end.min(old_end);
        if source_base >= source_end {
            continue;
        }
        source_ranges.push((source_base, source_end));

        let kept_base = source_base;
        let kept_mapping_end = source_end.min(kept_end);
        if kept_base >= kept_mapping_end {
            continue;
        }
        let source_offset = kept_base - mapping.base;
        let destination_base = new_addr
            .checked_add(kept_base - old_addr)
            .ok_or(AddressSpaceError::OutOfRange)?;
        let destination_len = kept_mapping_end - kept_base;
        let writeback = if let Some(original) = mapping.writeback.as_ref() {
            let first = usize::try_from(source_offset >> 12)
                .map_err(|_| AddressSpaceError::AllocationFailed)?;
            let pages = usize::try_from(destination_len >> 12)
                .map_err(|_| AddressSpaceError::AllocationFailed)?;
            let phys = clone_writeback_window(&original.phys, first, pages)?;
            Some(FileWriteback {
                offset: original
                    .offset
                    .checked_add(source_offset)
                    .ok_or(AddressSpaceError::OutOfRange)?,
                phys,
            })
        } else {
            None
        };
        destination.push(MappingOwner {
            base: destination_base,
            len: destination_len,
            file_offset: mapping
                .file_offset
                .checked_add(source_offset)
                .ok_or(AddressSpaceError::OutOfRange)?,
            mapper: mapping.mapper.clone(),
            ops: Arc::clone(&mapping.ops),
            futex_identity: mapping.futex_identity,
            lifetime: mapping.lifetime.clone(),
            private_copy: mapping.private_copy,
            zero_from: mapping.zero_from,
            file: mapping.file.clone(),
            provenance: mapping.provenance.clone(),
            pfn: mapping.pfn,
            vm_flags: mapping.vm_flags,
            madvise: mapping.madvise,
            writeback,
        });
    }

    source_ranges.sort_unstable_by_key(|range| range.0);
    let mut cursor = old_addr;
    for &(base, end) in &source_ranges {
        if base != cursor || end <= base {
            return Err(if base < cursor {
                AddressSpaceError::Overlap
            } else {
                AddressSpaceError::Unmapped
            });
        }
        cursor = end;
    }
    if cursor != old_end {
        return Err(AddressSpaceError::Unmapped);
    }

    destination.sort_unstable_by_key(|mapping| mapping.base);
    if new_len > old_len {
        let tail = destination.last_mut().ok_or(AddressSpaceError::Unmapped)?;
        let delta = new_len - old_len;
        if tail.base.saturating_add(tail.len) != new_addr + old_len {
            return Err(AddressSpaceError::Unmapped);
        }
        tail.len = tail
            .len
            .checked_add(delta)
            .ok_or(AddressSpaceError::OutOfRange)?;
    }
    let mut cursor = new_addr;
    for mapping in &destination {
        if mapping.base != cursor || mapping.len == 0 {
            return Err(AddressSpaceError::Unmapped);
        }
        cursor = cursor
            .checked_add(mapping.len)
            .ok_or(AddressSpaceError::OutOfRange)?;
    }
    if cursor != new_end {
        return Err(AddressSpaceError::Unmapped);
    }
    Ok(destination)
}

fn prepare_punch_suffixes_locked(
    owners: &[MappingOwner],
    base: u64,
    len: u64,
) -> Result<Vec<MappingOwner>, AddressSpaceError> {
    let end = base.checked_add(len).ok_or(AddressSpaceError::OutOfRange)?;
    let split_count = owners
        .iter()
        .filter(|mapping| {
            mapping
                .base
                .checked_add(mapping.len)
                .is_some_and(|mapping_end| mapping.base < base && mapping_end > end)
        })
        .count();
    let mut suffixes = Vec::new();
    suffixes
        .try_reserve_exact(split_count)
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
    for mapping in owners.iter() {
        let Some(mapping_end) = mapping.base.checked_add(mapping.len) else {
            continue;
        };
        if mapping.base >= base || mapping_end <= end {
            continue;
        }
        let mut writeback = None;
        if let Some(original) = mapping.writeback.as_ref() {
            let skip = ((end - mapping.base) / 4096) as usize;
            let tail = original.phys.get(skip..).unwrap_or_default();
            let mut phys = Vec::new();
            phys.try_reserve_exact(tail.len())
                .map_err(|_| AddressSpaceError::AllocationFailed)?;
            phys.extend_from_slice(tail);
            writeback = Some(FileWriteback {
                offset: original.offset.saturating_add(end - mapping.base),
                phys,
            });
        }
        suffixes.push(MappingOwner {
            base: end,
            len: mapping_end - end,
            file_offset: mapping.file_offset.saturating_add(end - mapping.base),
            mapper: mapping.mapper.clone(),
            ops: Arc::clone(&mapping.ops),
            futex_identity: mapping.futex_identity,
            lifetime: mapping.lifetime.clone(),
            private_copy: mapping.private_copy,
            zero_from: mapping.zero_from,
            file: mapping.file.clone(),
            provenance: mapping.provenance.clone(),
            pfn: mapping.pfn,
            vm_flags: mapping.vm_flags,
            madvise: mapping.madvise,
            writeback,
        });
    }
    Ok(suffixes)
}

/// Reserve every allocation required to split owner metadata before the
/// corresponding memory punch can become destructive. Only a mapping which
/// survives on both sides needs a new owner row and a copied writeback tail.
fn prepare_punch_locked(
    owners: &mut MappingOwnerGuard<'_>,
    base: u64,
    len: u64,
    additional_rows: usize,
) -> Result<Vec<MappingOwner>, AddressSpaceError> {
    let suffixes = prepare_punch_suffixes_locked(owners, base, len)?;
    owners
        .try_reserve_exact(
            suffixes
                .len()
                .checked_add(additional_rows)
                .ok_or(AddressSpaceError::AllocationFailed)?,
        )
        .map_err(|_| AddressSpaceError::AllocationFailed)?;
    owners.reserve_retired(&[(base, len)])?;
    Ok(suffixes)
}

/// Apply a punch after [`prepare_punch_locked`] has made every split
/// allocation infallible. Rows stay sorted by `base` for [`find_owner`]:
/// a surviving row keeps its place, a split row's suffix is inserted in
/// order, and a fully covered row is removed in place (not swapped with
/// the last row) and set aside for [`release_retired`].
fn commit_prepared_punch_locked(
    owners: &mut MappingOwnerGuard<'_>,
    base: u64,
    len: u64,
    suffixes: Vec<MappingOwner>,
) {
    let end = base
        .checked_add(len)
        .expect("prepared owner punch range changed");
    owners.view.invalidate();
    let (owners, mut retired) = owners.rows.split();
    let mut total = owners.len();
    let mut index = 0usize;
    let mut suffixes = suffixes.into_iter();
    let mut visited = 0usize;
    while visited < total {
        visited += 1;
        let mapping_end = owners[index].base.saturating_add(owners[index].len);
        if mapping_end <= base || owners[index].base >= end {
            index += 1;
            continue;
        }
        if owners[index].base < base {
            let split = mapping_end > end;
            owners[index].len = base - owners[index].base;
            let prefix_pages = (owners[index].len / 4096) as usize;
            if let Some(writeback) = owners[index].writeback.as_mut() {
                writeback.phys.truncate(prefix_pages);
            }
            index += 1;
            if split {
                insert_owner_sorted(
                    owners,
                    suffixes.next().expect("prepared owner suffix disappeared"),
                );
                // The suffix lands in the scan's path and is visited
                // (and skipped, its base at the punch end) on the next
                // iteration; the scan still owes every original row a
                // visit.
                total += 1;
            }
        } else if mapping_end > end {
            let skipped = end - owners[index].base;
            owners[index].base = end;
            owners[index].len = mapping_end - end;
            owners[index].file_offset = owners[index].file_offset.saturating_add(skipped);
            if let Some(writeback) = owners[index].writeback.as_mut() {
                let pages = (skipped / 4096) as usize;
                writeback.offset = writeback.offset.saturating_add(skipped);
                writeback.phys.drain(..pages.min(writeback.phys.len()));
            }
            index += 1;
        } else {
            retired.push(owners.remove(index));
        }
    }
    assert!(suffixes.next().is_none(), "unused prepared owner suffix");
}

/// Punch `[base, base + len)` out of the bucket, splitting a straddled
/// row into a prefix and a suffix. Rebuilds in order — survivors keep
/// their relative order and a split row's suffix follows its prefix —
/// so the base-sorted order [`find_owner`] relies on is preserved. A row
/// that is covered whole is set aside for [`release_retired`].
fn punch_locked(owners: &mut MappingOwnerGuard<'_>, base: u64, len: u64) {
    let Some(end) = base.checked_add(len) else {
        return;
    };
    owners.view.invalidate();
    let (owners, mut retired) = owners.rows.split();
    let old = core::mem::take(owners);
    for mut mapping in old {
        let Some(mapping_end) = mapping.base.checked_add(mapping.len) else {
            retired.push(mapping);
            continue;
        };
        if mapping_end <= base || mapping.base >= end {
            owners.push(mapping);
            continue;
        }
        if mapping.base < base {
            let original_base = mapping.base;
            let suffix = if mapping_end > end {
                let mut suffix = MappingOwner {
                    base: end,
                    len: mapping_end - end,
                    // The suffix starts `end - original_base` further into the
                    // file, exactly as its writeback offset below does. A
                    // stale offset here would fault the wrong page of the file
                    // into the surviving half of a punched mapping.
                    file_offset: mapping.file_offset.saturating_add(end - original_base),
                    mapper: mapping.mapper.clone(),
                    ops: Arc::clone(&mapping.ops),
                    futex_identity: mapping.futex_identity,
                    lifetime: mapping.lifetime.clone(),
                    private_copy: mapping.private_copy,
                    zero_from: mapping.zero_from,
                    file: mapping.file.clone(),
                    provenance: mapping.provenance.clone(),
                    pfn: mapping.pfn,
                    vm_flags: mapping.vm_flags,
                    madvise: mapping.madvise,
                    writeback: mapping.writeback.clone(),
                };
                if let Some(wb) = suffix.writeback.as_mut() {
                    let skip = ((end - original_base) / 4096) as usize;
                    wb.offset = wb.offset.saturating_add(end - original_base);
                    wb.phys = wb.phys.get(skip..).unwrap_or_default().to_vec();
                }
                Some(suffix)
            } else {
                None
            };
            mapping.len = base - mapping.base;
            if let Some(wb) = mapping.writeback.as_mut() {
                wb.phys.truncate((mapping.len / 4096) as usize);
            }
            owners.push(mapping);
            if let Some(suffix) = suffix {
                owners.push(suffix);
            }
        } else if mapping_end > end {
            let skipped = end - mapping.base;
            mapping.base = end;
            mapping.len = mapping_end - end;
            mapping.file_offset = mapping.file_offset.saturating_add(skipped);
            if let Some(wb) = mapping.writeback.as_mut() {
                let pages = (skipped / 4096) as usize;
                wb.offset = wb.offset.saturating_add(skipped);
                wb.phys = wb.phys.get(pages..).unwrap_or_default().to_vec();
            }
            owners.push(mapping);
        } else {
            retired.push(mapping);
        }
    }
}

pub(crate) fn fork_address_space(parent_id: u64, child_id: u64) {
    if parent_id == child_id {
        return;
    }
    let mut skipped = Vec::new();
    let parent_bucket = existing_mapping_owners(parent_id);
    let has_files = (parent_bucket.as_ref())
        .is_some_and(|parent_bucket| parent_bucket.has_files.load(Ordering::Acquire));
    let inherited: Vec<MappingOwner> = match parent_bucket {
        None => Vec::new(),
        Some(parent_bucket) => parent_bucket
            .lock()
            .iter()
            .filter(|mapping| {
                // mm/mmap.c::dup_mmap: a VM_DONTCOPY VMA is cleared from the
                // child's tree and never duplicated. Its range is removed from
                // the child's region copy by `finish_fork_address_space`.
                let dont_copy = mapping.vm_flags.dont_copy;
                if dont_copy {
                    skipped.push((mapping.base, mapping.len));
                }
                !dont_copy
            })
            .map(|mapping| MappingOwner {
                mapper: mapping.mapper.for_space(child_id),
                base: mapping.base,
                len: mapping.len,
                file_offset: mapping.file_offset,
                ops: Arc::clone(&mapping.ops),
                futex_identity: mapping.futex_identity,
                lifetime: mapping.lifetime.clone(),
                private_copy: mapping.private_copy,
                zero_from: mapping.zero_from,
                file: mapping.file.clone(),
                provenance: mapping.provenance.clone(),
                pfn: mapping.pfn,
                vm_flags: mapping.vm_flags,
                madvise: mapping.madvise,
                writeback: mapping.writeback.clone(),
            })
            .collect(),
    };
    // Most of what a driver takes back is VM_DONTCOPY and not here.
    let has_lifetimes = inherited.iter().any(|mapping| mapping.lifetime.is_some());
    let child_bucket = mapping_owners(child_id);
    child_bucket.lock().extend(inherited);
    if has_files {
        child_bucket.has_files.store(true, Ordering::Release);
    }
    if has_lifetimes {
        child_bucket.has_lifetimes.store(true, Ordering::Release);
    }
    // Recorded batches are NOT inherited (#737 step 2): clear any the
    // child somehow already holds, so a parent's advise can never
    // install pages in the child's space.
    drop_advice_records(child_id);
    if !skipped.is_empty() {
        FORK_DONT_COPY.lock().insert(child_id, skipped);
    }
}

/// Drop a fork child's owner rows for the parent's mappings under
/// `MADV_DONTFORK`, which its region copy does not have. The caller holds the
/// parent's VMA transaction.
pub(crate) fn withhold_dont_fork(parent: &narf_memory::AddressSpace, child_id: u64) {
    if parent.identity() == child_id {
        return;
    }
    for (start, end) in mappings_with(parent, RegionPerms::DONT_FORK) {
        punch(child_id, start, end - start);
    }
}

/// `[start, end)` of every mapping of `space` with all of `flags`, in address
/// order.
pub(crate) fn mappings_with(
    space: &narf_memory::AddressSpace,
    flags: RegionPerms,
) -> impl Iterator<Item = (u64, u64)> + '_ {
    let mut from = 0;
    core::iter::from_fn(move || {
        let (start, end) = space.next_mapping_with(from, flags)?;
        from = end;
        Some((start, end))
    })
}

/// `[start, end)` of the `VM_DONTCOPY` mappings of an address space, a driver's
/// and those under `MADV_DONTFORK`, in address order. A fork child does not get
/// them, nor what is kept for them elsewhere (`dup_mmap` skips the VMA before
/// `vma_dup_policy`).
pub(crate) fn withheld_mappings(
    parent: &AddressSpace,
) -> Result<Vec<(u64, u64)>, AddressSpaceError> {
    let mut withheld = Vec::new();
    let mut keep = |range: (u64, u64)| {
        withheld
            .try_reserve(1)
            .map_err(|_| AddressSpaceError::AllocationFailed)?;
        withheld.push(range);
        Ok::<_, AddressSpaceError>(())
    };
    if let Some(bucket) = existing_mapping_owners(parent.identity()) {
        for mapping in bucket.lock().iter().filter(|m| m.vm_flags.dont_copy) {
            keep((mapping.base, mapping.base.saturating_add(mapping.len)))?;
        }
    }
    for range in mappings_with(parent, RegionPerms::DONT_FORK) {
        keep(range)?;
    }
    withheld.sort_unstable();
    Ok(withheld)
}

/// `VM_DONTCOPY` ranges a fork child's region copy still holds, keyed by the
/// child's address-space identity. Memory's fork snapshot copies every
/// region; [`fork_address_space`] (run from its fork hook while the child is
/// unpublished) withholds their owners and records the ranges here.
static FORK_DONT_COPY: IrqSafeSpinLock<BTreeMap<u64, Vec<(u64, u64)>>> =
    IrqSafeSpinLock::new(BTreeMap::new());

/// Complete a fork's address-space copy before the child can run: remove
/// every `VM_DONTCOPY` region its owner row was withheld for, as
/// `dup_mmap`'s `vma_iter_clear_gfp` does. The regions are borrowed device
/// frames (`RegionPerms::SHARED`), so the punch frees nothing and the child,
/// never scheduled yet, has no leaf to invalidate. Every `clone_for_fork`
/// caller that publishes a child must call this; failure refuses the fork.
pub(crate) fn finish_fork_address_space(
    child: &narf_memory::AddressSpace,
) -> Result<(), AddressSpaceError> {
    let ranges = FORK_DONT_COPY.lock().remove(&child.identity());
    if let Some(ranges) = ranges {
        for (base, len) in ranges {
            child.punch_fixed(narf_memory::VirtAddr::new(base), len)?;
        }
    }
    Ok(())
}

/// Whether the owner row covering `va` is a private PFN mapping. `mremap`
/// applies `check_prep_vma`'s private-VMA refusal to it.
pub(crate) fn private_pfn_at(address_space_id: u64, va: u64) -> bool {
    existing_mapping_owners(address_space_id).is_some_and(|bucket| {
        bucket
            .lock()
            .iter()
            .any(|m| m.pfn.is_some() && m.base <= va && va - m.base < m.len)
    })
}

/// Whether the owner row covering `va` is `VM_DONTEXPAND` or `VM_PFNMAP` (a
/// private PFN mapping, or a driver's through `FileOps::mmap_vm_flags`):
/// `mremap`'s `check_prep_vma` refuses it `MREMAP_DONTUNMAP` and any growth.
pub(crate) fn dont_expand_at(address_space_id: u64, va: u64) -> bool {
    existing_mapping_owners(address_space_id).is_some_and(|bucket| {
        find_owner(&bucket.lock(), va).is_some_and(|m| m.vm_flags.dont_expand || m.vm_flags.pfn_map)
    })
}

/// `madvise_vma_behavior` for the advice a mapping keeps
/// (`MADV_DONTFORK`, `MADV_WIPEONFORK`, `MADV_DONTDUMP` and their opposites) on
/// `[start, end)`. `AlignmentMismatch` is `EINVAL`, `MappingLimit` and
/// `AllocationFailed` are `EAGAIN`; holes are the caller's to report.
///
/// A driver's `VM_DONTCOPY`, `VM_DONTDUMP`, `VM_IO` and the like are in its
/// owner row, so the rows say here what `madvise_vma_behavior` reads from
/// `vma->vm_flags`: a row that has the flag already is left as it is, whole,
/// and one the advice is not for ends the call.
pub(crate) fn madvise_vma_flag(
    space: &narf_memory::AddressSpace,
    start: u64,
    end: u64,
    advice: VmaAdvice,
) -> Result<(), AddressSpaceError> {
    space.with_vma_transaction(|| {
        let mut from = start;
        while from < end {
            let (stop, resume) = next_row_for_advice(space.identity(), from, end, advice);
            if from < stop {
                // SAFETY: the VMA transaction is held.
                unsafe { space.advise_vmas_locked(from, stop, advice) }?;
            }
            from = resume.ok_or(AddressSpaceError::AlignmentMismatch)?;
        }
        Ok(())
    })
}

/// The first owner row in `[from, end)` that [`madvise_vma_flag`] may not pass
/// on to its region: where it starts, and where to go on after it, or `None`
/// if the advice is not for it. `(end, Some(end))` without one.
fn next_row_for_advice(
    address_space_id: u64,
    from: u64,
    end: u64,
    advice: VmaAdvice,
) -> (u64, Option<u64>) {
    let none = (end, Some(end));
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return none;
    };
    let owners = bucket.lock();
    let first = owners.partition_point(|m| m.base.saturating_add(m.len) <= from);
    for m in owners[first..].iter().take_while(|m| m.base < end) {
        let flags = m.vm_flags;
        let (has_it, refused) = match advice {
            VmaAdvice::DontFork => (flags.dont_copy, false),
            VmaAdvice::DoFork => (false, flags.io),
            // "MADV_WIPEONFORK is only supported on anonymous memory."
            VmaAdvice::WipeOnFork => (false, true),
            VmaAdvice::KeepOnFork => (false, false),
            VmaAdvice::DontDump => (flags.dont_dump, false),
            VmaAdvice::DoDump => (false, flags.io || flags.pfn_map || flags.dont_expand),
        };
        if refused {
            return (m.base.max(from), None);
        }
        if has_it {
            return (
                m.base.max(from),
                Some(m.base.saturating_add(m.len).min(end)),
            );
        }
    }
    none
}

/// The `VM_DONTDUMP` and `VM_IO` mappings of an address space, as `(base,
/// len)`: `vma_dump_size` writes none of their contents.
pub(crate) fn dont_dump_ranges(space: &narf_memory::AddressSpace) -> Vec<(u64, u64)> {
    let mut out = existing_mapping_owners(space.identity()).map_or_else(Vec::new, |bucket| {
        bucket
            .lock()
            .iter()
            .filter(|m| m.vm_flags.dont_dump || m.vm_flags.io)
            .map(|m| (m.base, m.len))
            .collect::<Vec<_>>()
    });
    out.extend(
        mappings_with(space, RegionPerms::DONT_DUMP).map(|(start, end)| (start, end - start)),
    );
    out
}

/// A `no_split` row an operation on `[start, end)` would cut in two.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct UnsplittableCut {
    pub(crate) base: u64,
    pub(crate) len: u64,
}

/// The `no_split` rows (a driver `vm_ops->may_split` that refuses every
/// address, as `perf_mmap_may_split` does) that `[start, end)` cuts: the row
/// with `start` strictly inside it, then the one with `end`, in address
/// order, the same row once. Linux meets them in that order walking the
/// range's VMAs (`__split_vma` from `vms_gather_munmap_vmas` and
/// `vma_modify`, `prep_move_vma`).
pub(crate) fn unsplittable_cuts(
    address_space_id: u64,
    start: u64,
    end: u64,
) -> [Option<UnsplittableCut>; 2] {
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return [None, None];
    };
    let owners = bucket.lock();
    let cut_at = |addr: u64| {
        find_owner(&owners, addr)
            .filter(|m| m.vm_flags.no_split && m.base < addr)
            .map(|m| UnsplittableCut {
                base: m.base,
                len: m.len,
            })
    };
    let first = cut_at(start);
    let second = cut_at(end).filter(|cut| Some(*cut) != first);
    match first {
        Some(_) => [first, second],
        None => [second, None],
    }
}

/// Run `body` with the address space's `no_split` rows held in place.
///
/// Linux asks `vm_ops->may_split` and makes the split under one
/// `mmap_write_lock`, so no VMA a refusal protects can arrive between the
/// two. Most NARF operations ask under the VMA transaction they then make
/// their change in (`munmap`, `MAP_FIXED`, `shmat(SHM_REMAP)`, `mremap`,
/// `mbind`, `mseal`), and every `no_split` row is published or moved under
/// one too. `mprotect` cannot: the address space takes that transaction
/// itself, after the check. So `mprotect` holds this lock from its check to
/// its last change, and `mmap` of a mapping that refuses splits, `mseal` and an
/// `mremap` that may move one take it around their VMA transaction.
///
/// Order: a SysV mapping transaction, then this lock, then the VMA
/// transaction.
pub(crate) fn with_unsplittable_lock<R>(address_space_id: u64, body: impl FnOnce() -> R) -> R {
    let owners = mapping_owners(address_space_id);
    let _held = owners.unsplittable.lock();
    body()
}

/// Retire the `no_split` rows wholly inside `[start, end)`, which a `brk`
/// shrink just unmapped (`do_vmi_align_munmap` closes their VMAs: the last
/// unmap of a perf ring is `perf_mmap_close`). The caller holds
/// [`with_unsplittable_lock`] from before that unmap, so every such row in
/// the range is one the unmap removed: none can be published or moved there
/// meanwhile. [`release_retired`] closes them, once that lock is let go.
pub(crate) fn retire_unsplittable_within(address_space_id: u64, start: u64, end: u64) {
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return;
    };
    let inside = |m: &MappingOwner| {
        m.vm_flags.no_split && start <= m.base && m.base.saturating_add(m.len) <= end
    };
    {
        let mut owners = bucket.lock_mut();
        if !owners.iter().any(inside) {
            return;
        }
        let (owners, mut retired) = owners.rows.split();
        let (unmapped, kept): (Vec<_>, Vec<_>) =
            core::mem::take(owners).into_iter().partition(inside);
        *owners = kept;
        for row in unmapped {
            retired.push(row);
        }
    }
    scrub_advice_range(address_space_id, start, end - start);
}

/// Whether another holds the address space's [`with_unsplittable_lock`].
pub(crate) fn unsplittable_lock_held_for_test(address_space_id: u64) -> bool {
    existing_mapping_owners(address_space_id)
        .is_some_and(|owners| owners.unsplittable.try_lock().is_none())
}

/// Whether an operation on `[start, end)` would cut a `no_split` row:
/// `EINVAL` from `munmap`, `MAP_FIXED`, `shmat(SHM_REMAP)` and `mremap`.
pub(crate) fn split_refused(address_space_id: u64, start: u64, end: u64) -> bool {
    unsplittable_cuts(address_space_id, start, end)[0].is_some()
}

/// `madvise` behaviours that change a VMA's flags (`MADV_NORMAL`,
/// `MADV_SEQUENTIAL`, `MADV_RANDOM`, `MADV_HUGEPAGE`, `MADV_NOHUGEPAGE`),
/// applied as Linux's `madvise_walk_vmas` does to the `no_split` rows of
/// `[start, end)`: in address order, each whole row takes `advise(flags)`,
/// and the first row whose flags would change but that the range cuts
/// refuses the split, leaving the rows before it changed. `Err` is that
/// `EINVAL`.
pub(crate) fn madvise_unsplittable(
    address_space_id: u64,
    start: u64,
    end: u64,
    advise: impl Fn(u8) -> u8,
) -> Result<(), ()> {
    let Some(bucket) = existing_mapping_owners(address_space_id) else {
        return Ok(());
    };
    let mut owners = bucket.lock();
    // A row's madvise bits are no part of the futex view: no invalidation.
    for mapping in owners.rows.mapped.iter_mut() {
        let mapping_end = mapping.base.saturating_add(mapping.len);
        if !mapping.vm_flags.no_split || mapping_end <= start || end <= mapping.base {
            continue;
        }
        let advised = advise(mapping.madvise);
        if advised == mapping.madvise {
            continue;
        }
        if mapping.base < start || end < mapping_end {
            return Err(());
        }
        mapping.madvise = advised;
    }
    Ok(())
}

fn owner_count(address_space_id: u64) -> usize {
    existing_mapping_owners(address_space_id)
        .map(|owners| owners.lock().len())
        .unwrap_or(0)
}

/// Commit every dirty cached `MAP_SHARED` page of `ops`'s file and report
/// what `fsync` must: this call's own write failure, else a background
/// writeback failure nobody has been told about yet.
///
/// The file, not the caller: pages of this file dirtied through another
/// process's mapping, or left behind by one that has exited, are just as
/// much `fsync`'s responsibility (`file_write_and_wait_range` works on the
/// inode's mapping, whoever dirtied it).
pub(crate) fn flush_current_file(ops: &Arc<dyn FileOps>) -> Result<(), FsError> {
    writeback::sync_file(ops, 0, u64::MAX)
}

/// Commit the cached pages behind the current process's shared file
/// mappings overlapping `[base, base + len)` — `msync(MS_SYNC)`, which is
/// `vfs_fsync_range` over the file range each VMA covers. A zero length
/// follows Linux's no-op convention.
pub(crate) fn flush_current_range(base: u64, len: u64) -> Result<(), FsError> {
    if len == 0 {
        return Ok(());
    }
    let Some(end) = base.checked_add(len) else {
        return Err(FsError::InvalidData);
    };
    let address_space_id = current_address_space_id().ok_or(FsError::InvalidData)?;
    let Some(owner_bucket) = existing_mapping_owners(address_space_id) else {
        return Ok(());
    };
    let (ranges, files) = {
        let owners = owner_bucket.lock();
        let mut ranges: Vec<(Arc<dyn FileOps>, u64, u64)> = Vec::new();
        let mut files: Vec<(Arc<dyn FileOps>, _)> = Vec::new();
        for mapping in owners
            .iter()
            .filter(|mapping| mapping.base < end && base < mapping.base.saturating_add(mapping.len))
        {
            if mapping.writeback.is_some() {
                let low = base.max(mapping.base);
                let high = end.min(mapping.base.saturating_add(mapping.len));
                ranges.push((
                    Arc::clone(&mapping.ops),
                    mapping.file_offset.saturating_add(low - mapping.base),
                    mapping.file_offset.saturating_add(high - mapping.base),
                ));
            }
            if !mapping.private_copy
                && !files
                    .iter()
                    .any(|(file, _)| Arc::ptr_eq(file, &mapping.ops))
            {
                files.push((Arc::clone(&mapping.ops), mapping.provenance.clone()));
            }
        }
        (ranges, files)
    };
    for (ops, low, high) in ranges {
        writeback::sync_file(&ops, low, high)?;
    }
    // Direct page-cache mappings have no fallback frames to copy. Their
    // filesystem marks faulted folios dirty, so msync completes by driving
    // that inode's ordinary writeback path after all fallback copies.
    for (ops, provenance) in files {
        // A fatal signal ends the wait for the commit, which finishes
        // without the dying caller (`killable_wait::fsync`). `msync` reports
        // -EINTR for a flush a fatal signal cut short, here or between the
        // batches above.
        match crate::killable_wait::fsync(&ops, provenance.map(|held| held as _), false) {
            Ok(Some(Ok(()))) => {}
            Ok(Some(Err(error))) => return Err(error),
            Ok(None) => return Err(FsError::Io(narf_block::BlockError::IOError)),
            Err(crate::killable_wait::Killed) => return Ok(()),
        }
    }
    Ok(())
}

/// Linux `unmap_mapping_range` for a shrinking direct-mapped file. Zap the
/// page-aligned suffix of every VMA whose file offsets are wholly beyond
/// the new EOF — frames retired, VMAs kept, so a later grow lets the same
/// mapping fault the range back in (#691). Windows the memory zap cannot
/// retain (swap-backed, huge) fall back to full removal inside the zap
/// itself and are mirrored as punches in the owner rows. This runs before
/// the filesystem removes cache folios, balancing their external mapping
/// holds while the frames are still owned.
pub fn truncate_file_mappings(
    file: &dyn FileOps,
    new_len: u64,
) -> Result<(), narf_filesystem::FsError> {
    let first_invalid = new_len
        .checked_add(4095)
        .ok_or(narf_filesystem::FsError::InvalidData)?
        & !4095;
    // Linux `unmap_mapping_range` walks `mapping->i_mmap`: the VMAs of THIS
    // file. A file nobody maps has none, and its truncate — every shell
    // `>` redirection onto a tmpfs file — looks at no address space and
    // takes no lock here.
    let mappers = file_mappers(file.mmap_backing_identity());
    if mappers.is_empty() {
        writeback::invalidate_beyond_eof(file);
        return Ok(());
    }
    let mut spaces = crate::handlers::all_address_spaces();
    if let Some(current) = crate::handlers::active_user_as() {
        if !spaces.iter().any(|space| Arc::ptr_eq(space, &current)) {
            spaces.push(current);
        }
    }

    for address_space in spaces {
        let id = address_space.identity();
        // Only the address spaces that map the file. The VMA transaction
        // taken below is an interrupts-off spinlock its owner holds for the
        // whole of a VMA operation; a process that does not map this file
        // must never be waited for.
        if !mappers.contains(&id) {
            continue;
        }
        let Some(owner_bucket) = existing_mapping_owners(id) else {
            continue;
        };
        TRUNCATE_SPACE_VISITS.fetch_add(1, Ordering::Relaxed);
        let result = address_space.with_vma_transaction(|| {
            narf_memory::with_address_space_shared_mapping_transaction(id, || {
                // Snapshot only after both transactions are held. Otherwise a
                // concurrent unmap/remap could replace one of these virtual
                // ranges between the identity check and the zap, and a file
                // truncation would tear down the unrelated replacement VMA.
                let ranges: Vec<(u64, u64)> = owner_bucket
                    .lock()
                    .iter()
                    .filter(|mapping| {
                        mapping.ops.mmap_backing_identity() == file.mmap_backing_identity()
                    })
                    .filter_map(|mapping| {
                        let file_end = mapping.file_offset.checked_add(mapping.len)?;
                        let invalid_offset = first_invalid.max(mapping.file_offset);
                        (invalid_offset < file_end).then(|| {
                            let base = mapping.base + (invalid_offset - mapping.file_offset);
                            (base, file_end - invalid_offset)
                        })
                    })
                    .collect();
                for (base, len) in ranges {
                    // The outcome is consumed by the owner mirror inside
                    // `publish_current_zap`; the truncate itself succeeds
                    // either way (retained-and-zapped, or removed by the
                    // zap's fallback punch).
                    let _ = publish_current_zap(id, base, len, || {
                        // SAFETY: the enclosing closures hold this address
                        // space's VMA and shared-owner transactions in order.
                        unsafe {
                            address_space.zap_mapping_range_locked_for_syscall_with_shared(
                                narf_memory::VirtAddr::new(base),
                                len,
                                true,
                            )
                        }
                    })?;
                }
                Ok::<(), AddressSpaceError>(())
            })
        });
        // The zap may have had to unmap a range whole.
        release_retired(id);
        result.map_err(|_| narf_filesystem::FsError::OutOfMemory)?;
    }
    // The file shrank: recorded batches against it are stale in every
    // space (#737 step 2). The per-space punches above already trimmed
    // the ranges they unmapped; this drops the file's records
    // wholesale (including batches for ranges that stayed mapped but
    // moved past EOF). The fault-side clamp to the current i_size is
    // the guarantee either way.
    trim_advice_records_for_file(file.mmap_backing_identity());
    // The zaps above left every page past the new EOF unmapped, and a dirty
    // one is still in the cache waiting for writeback. Its bytes no longer
    // belong to the file: written back they would extend it again, and
    // adopted by a later mapping they would show data the truncate removed.
    // Linux `truncate_inode_pages_range` drops such folios, dirty or not,
    // and zeroes the tail of the one that straddles the new EOF.
    writeback::invalidate_beyond_eof(file);
    Ok(())
}

/// Whether `ops` can have pages in the shared-mapping cache, so that a write
/// to it has to be kept in step with them.
///
/// A stream (pipe, FIFO), a socket and an anon-inode file (eventfd, timerfd,
/// signalfd, epoll, ...) cannot: their writes are not bytes at a file offset.
/// Linux gives none of them an `address_space` that `generic_perform_write`
/// or `filemap_fault` serves — a pipe and a socket have their own buffers,
/// and every `anon_inodefs` file shares one inode with no page cache. Their
/// writes skip the cache's bookkeeping: no in-flight stamp, no content-change
/// count, no cache lock. Everything else, a file whose backend this cannot
/// classify included, keeps it.
pub(crate) fn holds_file_pages(ops: &dyn FileOps) -> bool {
    !(ops.is_stream()
        || ops.anon_name().is_some()
        || ops
            .as_any()
            .is_some_and(|any| any.is::<crate::socket::SocketFile>()))
}

/// Fold a completed `write(2)`-family write into every cached page it
/// overlaps, so live `MAP_SHARED` mappings observe the new bytes and a later
/// writeback cannot resurrect the pre-write image.
///
/// The live page always takes the bytes: `write(2)` is the last writer of
/// that range (Linux writes through the same folio a mapping sees). What
/// happens to the page's clean image — the record of what the file holds —
/// depends on whether a writeback batch could have written this page while
/// the `write(2)` was in flight:
///
/// * No batch holds the page and none has written it since `stamp` was
///   taken (before the write began): the file holds exactly these bytes, so
///   they join the clean image. A page that differed from the file only by
///   this write is clean again and is not written a second time; a range a
///   mapping had dirtied and this write then overwrote is settled too —
///   file, page and clean image all hold the `write(2)` bytes.
/// * A batch holds the page, or wrote it after `stamp`: its image of the
///   page predates this write and may have reached the file after it. The
///   order on the file is unknown, so the clean image is left alone. The
///   page now differs from it, which is what makes the next writeback pass
///   write the `write(2)` bytes again. Claiming them clean here could leave
///   the file with the batch's older bytes for good.
///
/// The cache generation is deliberately left alone: an idle page whose
/// generation a filesystem can no longer vouch for must still fail reuse
/// validation, exactly as before.
pub(crate) fn note_file_written(
    ops: &Arc<dyn FileOps>,
    offset: u64,
    bytes: &[u8],
    stamp: writeback::WriteStamp,
) {
    if bytes.is_empty() || !holds_file_pages(ops.as_ref()) {
        return;
    }
    // Before the fold: a fill that read from before this write must not be
    // published after it (see `writeback::note_content_change`).
    writeback::note_content_change(ops.mmap_backing_identity());
    let identity = shared_file_identity(ops.as_ref());
    let mut done = 0usize;
    let mut raced_idle = false;
    while done < bytes.len() {
        let cur = offset + done as u64;
        let page_offset = cur & !4095;
        let in_page = (cur - page_offset) as usize;
        let n = core::cmp::min(4096 - in_page, bytes.len() - done);
        {
            let mut pages = SHARED_FILE_PAGES.lock();
            if let Some(&phys) = pages
                .by_file
                .get(&SharedFilePages::key(identity, page_offset))
            {
                let mut now_idle_dirty = false;
                if let Some(page) = pages.by_phys.get_mut(&phys).filter(|page| {
                    page.offset == page_offset && shared_page_matches_ops(page, identity)
                }) {
                    // SAFETY: the cache entry owns `phys` while the cache
                    // lock is held, so no final release can free the frame
                    // during this copy; the frame is identity-mapped.
                    let frame = unsafe {
                        core::slice::from_raw_parts_mut(page.phys.kernel_mut_ptr::<u8>(), 4096)
                    };
                    frame[in_page..in_page + n].copy_from_slice(&bytes[done..done + n]);
                    if page.wb_pins == 0 && page.wb_seq <= stamp.seq {
                        // The file has these bytes: the page's dirty state
                        // is whatever it was.
                    } else {
                        page.redirtied = true;
                        page.dirty = true;
                        page.count();
                        now_idle_dirty = page.mappings == 0 && page.pending == 0;
                    }
                }
                if now_idle_dirty {
                    pages.mark_idle_dirty(phys, ops);
                    raced_idle = true;
                }
            }
        }
        done += n;
    }
    if raced_idle {
        writeback::kick();
    }
}

mod writeback;
/// Kernel tests: `(dirty, listed idle-dirty, mappings)` of `ops`'s cached
/// page at `offset`, if there is one.
pub(crate) fn cached_page_state_for_test(
    ops: &dyn FileOps,
    offset: u64,
) -> Option<(bool, bool, usize)> {
    let identity = shared_file_identity(ops);
    let pages = SHARED_FILE_PAGES.lock();
    let phys = pages
        .by_file
        .get(&SharedFilePages::key(identity, offset & !4095))?;
    let page = pages.by_phys.get(phys)?;
    Some((page.dirty, page.idle_dirty, page.mappings))
}
/// Kernel tests: run the flusher's mapped-page reclaim step directly.
/// Used by the x86_64 `sys_mmap` tests only.
#[cfg(target_arch = "x86_64")]
pub(crate) fn reclaim_mapped_for_test(target: usize) -> usize {
    let pass = narf_memory::reclaim::ReclaimCtx::for_node(0, target);
    writeback::reclaim_mapped(u64::MAX, &pass)
}
pub(crate) use writeback::shrink_all_for_test;
/// Read by the x86_64 `sys_mmap` writeback tests only.
#[cfg(target_arch = "x86_64")]
pub(crate) use writeback::BATCH_PAGES as WRITEBACK_BATCH_PAGES;
pub(crate) use writeback::{
    device_mapped, forget_device, read_epoch, sync_all_files_async, write_and_note_with_options,
};
pub(crate) use writeback::{
    fallocate_serialized, flush_file_for_read, overlay_dirty, size_change_serialized,
    sync_all_files, throttle_dirtier, unmapped, writable_mapping, write_stamp, write_stamp_for,
};

#[cfg(feature = "kernel-test")]
#[path = "mapped_file_teardown_tests.rs"]
mod teardown_tests;

#[cfg(feature = "kernel-test")]
#[path = "mapped_file/futex_index_tests.rs"]
mod futex_index_tests;

mod tests {
    use super::*;
    use alloc::boxed::Box;
    use core::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use narf_filesystem::{FsFuture, Mode, Stat};
    use narf_kernel_test::{kernel_test_in, TestResult};

    static DROPS: AtomicUsize = AtomicUsize::new(0);
    static LIFETIME_DROPS: AtomicUsize = AtomicUsize::new(0);

    struct TestOwner;

    struct FixedRemapOwner;

    struct CacheableOwner {
        generation: AtomicU64,
    }

    struct TestLifetime;

    impl Drop for TestLifetime {
        fn drop(&mut self) {
            LIFETIME_DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl Drop for TestOwner {
        fn drop(&mut self) {
            DROPS.fetch_add(1, Ordering::Relaxed);
        }
    }

    impl FileOps for TestOwner {
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }

        fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move { Ok(buf.len()) })
        }

        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
    }

    impl FileOps for FixedRemapOwner {
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }

        fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move { Ok(buf.len()) })
        }

        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
    }

    impl FileOps for CacheableOwner {
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }

        fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move { Ok(buf.len()) })
        }

        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }

        fn mmap_cache_generation(&self) -> Option<u64> {
            Some(self.generation.load(Ordering::Acquire))
        }
    }

    fn smoke_advice_record_splits_stay_bounded() -> TestResult {
        const SPACE: u64 = u64::MAX - 1001;
        drop_advice_records(SPACE);
        let records = advice_records(SPACE);
        insert_advice_record(
            &mut records.lock(),
            AdviceRecord {
                base: 0x1000,
                len: 128 * 4096,
                ops: Arc::new(FixedRemapOwner),
            },
        );
        let result = (|| {
            for page in (1..64).step_by(2) {
                scrub_advice_range(SPACE, 0x1000 + page * 4096, 4096);
                let snapshot = records.lock();
                if snapshot.len() > MAX_ADVICE_RECORDS {
                    return TestResult::Fail("partial unmaps grew advice metadata past its cap");
                }
                if snapshot.iter().any(|r| {
                    r.base <= 0x1000 + page * 4096 && 0x1000 + page * 4096 < r.base + r.len
                }) {
                    return TestResult::Fail("scrub retained a record over an unmapped hole");
                }
            }
            TestResult::Pass
        })();
        drop_advice_records(SPACE);
        result
    }
    kernel_test_in!(
        "userspace/batch_restore",
        smoke_advice_record_splits_stay_bounded
    );

    fn smoke_mapped_file_owner_lifecycle() -> TestResult {
        const PARENT: u64 = u64::MAX - 20;
        const CHILD: u64 = u64::MAX - 19;
        drop_address_space(PARENT);
        drop_address_space(CHILD);
        DROPS.store(0, Ordering::Relaxed);
        LIFETIME_DROPS.store(0, Ordering::Relaxed);

        let owner: Arc<dyn FileOps> = Arc::new(TestOwner);
        let lifetime: Arc<dyn MmapLifetime> = Arc::new(TestLifetime);
        register(
            PARENT,
            0x1000,
            0x3000,
            0,
            Arc::clone(&owner),
            Some(Arc::clone(&lifetime)),
            None,
        );
        drop(owner);
        drop(lifetime);
        if DROPS.load(Ordering::Relaxed) != 0
            || LIFETIME_DROPS.load(Ordering::Relaxed) != 0
            || owner_count(PARENT) != 1
        {
            return TestResult::Fail("mapping did not retain its file owner");
        }

        // CLONE_VM creates another process identity but not another mm/VMA.
        // Treating that as fork used to duplicate PID-keyed rows and let one
        // sibling's MAP_FIXED/unmap leave the other's stale row behind.
        fork_address_space(PARENT, PARENT);
        if owner_count(PARENT) != 1 {
            return TestResult::Fail("CLONE_VM duplicated an address-space owner");
        }

        fork_address_space(PARENT, CHILD);
        if owner_count(CHILD) != 1 {
            return TestResult::Fail("fork did not inherit the mapping owner");
        }

        // Punch the middle page: parent retains prefix + suffix references.
        punch(PARENT, 0x2000, 0x1000);
        if owner_count(PARENT) != 2 {
            return TestResult::Fail("MAP_FIXED punch did not split the mapping owner");
        }
        drop_address_space(PARENT);
        if DROPS.load(Ordering::Relaxed) != 0
            || LIFETIME_DROPS.load(Ordering::Relaxed) != 0
            || owner_count(CHILD) != 1
        {
            return TestResult::Fail("parent exit released an inherited mapping owner");
        }
        drop_address_space(CHILD);
        if DROPS.load(Ordering::Relaxed) != 1 || LIFETIME_DROPS.load(Ordering::Relaxed) != 1 {
            return TestResult::Fail("last mapping did not release all backing owners");
        }
        TestResult::Pass
    }

    kernel_test_in!("userspace/perf", smoke_mapped_file_owner_lifecycle);

    /// What an unmap takes off is closed once the operation holds no lock any
    /// more, and before it returns: `CloseRetired` is declared ahead of the
    /// guards.
    fn smoke_mapped_file_unmap_closes_after_its_locks() -> TestResult {
        const SPACE: u64 = u64::MAX - 21;
        drop_address_space(SPACE);
        LIFETIME_DROPS.store(0, Ordering::Relaxed);
        register(
            SPACE,
            0x1000,
            0x3000,
            0,
            Arc::new(TestOwner),
            Some(Arc::new(TestLifetime) as Arc<dyn MmapLifetime>),
            None,
        );
        let under_locks = {
            let _closing = CloseRetired(SPACE);
            if publish_current_punch(SPACE, 0x1000, 0x3000, || Ok(())).is_err() {
                return TestResult::Fail("the punch failed");
            }
            LIFETIME_DROPS.load(Ordering::Relaxed)
        };
        let after = LIFETIME_DROPS.load(Ordering::Relaxed);
        let rows = owner_count(SPACE);
        drop_address_space(SPACE);
        if under_locks != 0 {
            return TestResult::Fail("an unmap closed a mapping under its locks");
        }
        if after != 1 || rows != 0 {
            return TestResult::Fail("an unmap returned before it closed the mapping");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "userspace/perf",
        smoke_mapped_file_unmap_closes_after_its_locks
    );

    static CLOSED: AtomicUsize = AtomicUsize::new(0);
    static CLOSED_UNDER_LOCK: AtomicUsize = AtomicUsize::new(0);

    /// Of which address space the row of a [`LockWitness`] is.
    const WITNESSED: u64 = u64::MAX - 22;

    /// A file whose `Drop` looks whether the rows of its mapping are locked.
    struct LockWitness;

    impl Drop for LockWitness {
        fn drop(&mut self) {
            let is_locked = existing_mapping_owners(WITNESSED)
                .is_some_and(|bucket| bucket.rows.try_lock().is_none());
            CLOSED.fetch_add(1, Ordering::Relaxed);
            CLOSED_UNDER_LOCK.fetch_add(usize::from(is_locked), Ordering::Relaxed);
        }
    }

    impl FileOps for LockWitness {
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }

        fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move { Ok(buf.len()) })
        }

        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }
    }

    /// A mapping that is replaced or unmapped keeps its file until
    /// [`release_retired`], which lets go of it with the rows unlocked.
    fn smoke_mapped_file_is_closed_without_the_locks() -> TestResult {
        const BASE: u64 = 0x1000;
        const LEN: u64 = 0x3000;
        let map = || {
            register(WITNESSED, BASE, LEN, 0, Arc::new(LockWitness), None, None);
        };
        let closed = || CLOSED.load(Ordering::Relaxed);
        drop_address_space(WITNESSED);
        CLOSED.store(0, Ordering::Relaxed);
        CLOSED_UNDER_LOCK.store(0, Ordering::Relaxed);

        // munmap, an anonymous MAP_FIXED, and the target of an mremap.
        let unmaps: [fn() -> bool; 3] = [
            || publish_current_punch(WITNESSED, BASE, LEN, || Ok(())).is_ok(),
            || {
                publish_current_unowned_mapping(WITNESSED, BASE, LEN, true, || Ok(()), |()| Ok(()))
                    .is_ok()
            },
            || publish_fixed_remap(WITNESSED, BASE, LEN, || Ok(())).is_ok(),
        ];
        for (done, unmap) in unmaps.into_iter().enumerate() {
            map();
            if !unmap() || owner_count(WITNESSED) != 0 {
                return TestResult::Fail("the mapping was not taken out");
            }
            if closed() != done {
                return TestResult::Fail("the unmap closed the file under its locks");
            }
            release_retired(WITNESSED);
            if closed() != done + 1 {
                return TestResult::Fail("the file of an unmapped mapping was not closed");
            }
        }

        // A part that stays mapped keeps the file.
        map();
        let is_punched = publish_current_punch(WITNESSED, BASE, 0x1000, || Ok(())).is_ok();
        release_retired(WITNESSED);
        if !is_punched || owner_count(WITNESSED) != 1 || closed() != 3 {
            return TestResult::Fail("a partial unmap closed the file");
        }

        // The end of the address space closes what still waits.
        let is_unmapped = publish_current_punch(WITNESSED, BASE, LEN, || Ok(())).is_ok();
        let waited = closed() == 3;
        drop_address_space(WITNESSED);
        if !is_unmapped || !waited || closed() != 4 {
            return TestResult::Fail("the end of the address space did not close the file");
        }
        if CLOSED_UNDER_LOCK.load(Ordering::Relaxed) != 0 {
            return TestResult::Fail("a file was closed with the rows locked");
        }
        TestResult::Pass
    }

    kernel_test_in!("userspace", smoke_mapped_file_is_closed_without_the_locks);

    fn smoke_mapped_file_fixed_remap_mirrors_target_outcome() -> TestResult {
        const ADDRESS_SPACE: u64 = u64::MAX - 18;
        const POST_PUNCH: u64 = 0x4000;
        const EARLY_FAILURE: u64 = 0x8000;
        const SPLIT: u64 = 0xc000;
        drop_address_space(ADDRESS_SPACE);
        let owner: Arc<dyn FileOps> = Arc::new(FixedRemapOwner);
        register(
            ADDRESS_SPACE,
            POST_PUNCH,
            0x1000,
            0,
            Arc::clone(&owner),
            None,
            None,
        );
        register(
            ADDRESS_SPACE,
            EARLY_FAILURE,
            0x1000,
            0x1000,
            Arc::clone(&owner),
            None,
            None,
        );
        register(
            ADDRESS_SPACE,
            SPLIT,
            0x3000,
            0x2000,
            Arc::clone(&owner),
            None,
            None,
        );

        let post_punch = publish_fixed_remap(ADDRESS_SPACE, POST_PUNCH, 0x1000, || {
            Err::<(), _>(narf_memory::FixedRelocationError {
                error: AddressSpaceError::AllocationFailed,
                target_punched: true,
                source_shrunk: false,
            })
        });
        let early = publish_fixed_remap(ADDRESS_SPACE, EARLY_FAILURE, 0x1000, || {
            Err::<(), _>(narf_memory::FixedRelocationError {
                error: AddressSpaceError::LockLimit,
                target_punched: false,
                source_shrunk: false,
            })
        });
        let split = publish_fixed_remap(ADDRESS_SPACE, SPLIT + 0x1000, 0x1000, || Ok(()));
        let mut owners = existing_mapping_owners(ADDRESS_SPACE)
            .map(|bucket| {
                bucket
                    .lock()
                    .iter()
                    .map(|mapping| mapping.base)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        owners.sort_unstable();
        drop_address_space(ADDRESS_SPACE);
        if post_punch
            != Err(narf_memory::FixedRelocationError {
                error: AddressSpaceError::AllocationFailed,
                target_punched: true,
                source_shrunk: false,
            })
            || early
                != Err(narf_memory::FixedRelocationError {
                    error: AddressSpaceError::LockLimit,
                    target_punched: false,
                    source_shrunk: false,
                })
            || split != Ok(())
            || owners != alloc::vec![EARLY_FAILURE, SPLIT, SPLIT + 0x2000]
        {
            return TestResult::Fail("fixed-remap owner punch did not mirror memory outcome");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "userspace",
        smoke_mapped_file_fixed_remap_mirrors_target_outcome
    );

    fn smoke_mapped_file_zap_mirrors_all_outcomes() -> TestResult {
        const ADDRESS_SPACE: u64 = u64::MAX - 21;
        const BASE: u64 = 0x1_0000;
        drop_address_space(ADDRESS_SPACE);
        let owner: Arc<dyn FileOps> = Arc::new(FixedRemapOwner);
        register(
            ADDRESS_SPACE,
            BASE,
            0x3000,
            0,
            Arc::clone(&owner),
            None,
            Some(FileWriteback {
                offset: 0,
                phys: alloc::vec![
                    PhysAddr::new(0x11_000),
                    PhysAddr::new(0x12_000),
                    PhysAddr::new(0x13_000),
                ],
            }),
        );
        let snapshot = || {
            existing_mapping_owners(ADDRESS_SPACE).map(|bucket| {
                bucket
                    .lock()
                    .iter()
                    .map(|mapping| {
                        (
                            mapping.base,
                            mapping.len,
                            mapping
                                .writeback
                                .as_ref()
                                .map(|writeback| writeback.phys.clone()),
                        )
                    })
                    .collect::<Vec<_>>()
            })
        };

        // Retained: the row survives whole; only the window's recorded
        // writeback frame is forgotten.
        let retained = publish_current_zap(ADDRESS_SPACE, BASE + 0x1000, 0x1000, || {
            Ok(ZapOutcome::Retained)
        });
        // Failure: owner rows must not move at all.
        let failed = publish_current_zap(ADDRESS_SPACE, BASE, 0x1000, || {
            Err(AddressSpaceError::AllocationFailed)
        });
        let after_retained = snapshot();
        // RangeRemoved (the memory fallback to a full punch): rows retire
        // exactly like a punch — the window tail goes away and the
        // surviving prefix keeps its (already zapped) frame list.
        let removed = publish_current_zap(ADDRESS_SPACE, BASE + 0x2000, 0x1000, || {
            Ok(ZapOutcome::RangeRemoved)
        });
        let after_removed = snapshot();
        drop_address_space(ADDRESS_SPACE);
        if retained != Ok(ZapOutcome::Retained)
            || failed != Err(AddressSpaceError::AllocationFailed)
            || removed != Ok(ZapOutcome::RangeRemoved)
            || after_retained
                != Some(alloc::vec![(
                    BASE,
                    0x3000,
                    Some(alloc::vec![
                        PhysAddr::new(0x11_000),
                        PhysAddr::new(0),
                        PhysAddr::new(0x13_000),
                    ]),
                )])
            || after_removed
                != Some(alloc::vec![(
                    BASE,
                    0x2000,
                    Some(alloc::vec![PhysAddr::new(0x11_000), PhysAddr::new(0)]),
                )])
        {
            return TestResult::Fail("truncate zap owner mirror diverged from the memory outcome");
        }
        TestResult::Pass
    }

    kernel_test_in!("userspace", smoke_mapped_file_zap_mirrors_all_outcomes);

    /// A generation-disciplined generic-fallback file whose `read` can
    /// be armed to land a shrink-truncate in the middle of a demand
    /// fill: the fill's entry checks pass against the old size, then
    /// the read publishes the new EOF and bumps the generation (the
    /// #690 filesystem ordering) and runs the real truncate revoke
    /// composition — VMA transaction → shared-owner transaction →
    /// `publish_current_zap` over the zap primitive — before returning
    /// the pre-shrink bytes. That is the parked-fill interleave of
    /// #691's second review, modelled on one stack: claim and finish
    /// are memory's real code, the fill is the real hook, and only the
    /// scheduling of the truncate is modelled.
    struct ZapRaceOwner {
        size: AtomicU64,
        generation: AtomicU64,
        store: IrqSafeSpinLock<alloc::vec::Vec<u8>>,
        identity: usize,
        zap_as: IrqSafeSpinLock<Option<Arc<narf_memory::AddressSpace>>>,
        zap_base: AtomicU64,
        zap_armed: core::sync::atomic::AtomicBool,
        zap_outcome: AtomicU64,
    }

    impl FileOps for ZapRaceOwner {
        fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            if offset == 4096 && self.zap_armed.swap(false, Ordering::AcqRel) {
                // The shrink lands mid-fill. Generation bump and EOF
                // publication first, then the revoke — a filesystem
                // that revoked first would let this fill's registration
                // check (below) observe a state no real truncate
                // produces.
                self.generation.fetch_add(1, Ordering::Release);
                self.size.store(4096, Ordering::Release);
                let aspace = self.zap_as.lock().clone();
                if let Some(aspace) = aspace {
                    let id = aspace.identity();
                    let base = self.zap_base.load(Ordering::Acquire);
                    let outcome = aspace.with_vma_transaction(|| {
                        narf_memory::with_address_space_shared_mapping_transaction(id, || {
                            publish_current_zap(id, base, 4096, || {
                                // SAFETY: this closure runs under the
                                // VMA -> shared-owner transaction order
                                // `truncate_file_mappings` itself uses.
                                unsafe {
                                    aspace.zap_mapping_range_locked_for_syscall_with_shared(
                                        narf_memory::VirtAddr::new(base),
                                        4096,
                                        true,
                                    )
                                }
                            })
                        })
                    });
                    self.zap_outcome.store(
                        match outcome {
                            Ok(ZapOutcome::Retained) => 1,
                            Ok(ZapOutcome::RangeRemoved) => 2,
                            Err(_) => 3,
                        },
                        Ordering::Release,
                    );
                }
            }
            let n = {
                let store = self.store.lock();
                let start = (offset as usize).min(store.len());
                let n = buf.len().min(store.len() - start);
                buf[..n].copy_from_slice(&store[start..start + n]);
                n
            };
            Box::pin(async move { Ok(n) })
        }

        fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            let mut store = self.store.lock();
            let start = offset as usize;
            if store.len() < start + buf.len() {
                store.resize(start + buf.len(), 0);
            }
            store[start..start + buf.len()].copy_from_slice(buf);
            Box::pin(async move { Ok(buf.len()) })
        }

        fn stat(&self) -> Stat {
            Stat {
                size: self.size.load(Ordering::Acquire),
                blocks: 0,
                mode: Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }

        fn mmap_cache_generation(&self) -> Option<u64> {
            Some(self.generation.load(Ordering::Acquire))
        }

        fn mmap_backing_identity(&self) -> usize {
            self.identity
        }
    }

    /// The userspace half of the zap straddle: a fault parked in its
    /// fill while a shrink crosses its page must not end up resident,
    /// must refuse at EOF while the file stays shrunk, must serve the
    /// file's CURRENT bytes after a regrow (never the pre-shrink
    /// folio), and must leave the retained owner row's writeback slot
    /// EMPTY — the cancelled fill's frame had its mapping hold released
    /// by the fault path's false path, so a slot naming it would let a
    /// later msync write back through an unheld frame.
    fn smoke_mapped_file_zap_cancels_straddling_fill() -> TestResult {
        // The base must sit in the AS-private part of the PML4[1]
        // subtree: PDPT[0] (virt 0x80_0000_0000..0x80_4000_0000).
        // PDPT[1..512] of every user root is a verbatim copy of the
        // kernel's high-MMIO identity map — 1 GiB huge leaves — so a
        // base under PDPT[1] (the old 0x80_6000_0000) can never take
        // a 4 KiB demand leaf: `map_4kb_demand` refuses with
        // EncounteredHugePage and the fault fails NotImplemented
        // before any zap behaviour is exercised.
        const VB: u64 = 0x0000_0080_2000_0000;
        // SAFETY: kernel tests run with paging enabled; the new root is
        // owned by this fixture, as in the syscall-ABI fixtures.
        let aspace = match unsafe { narf_memory::AddressSpace::new_for_user() } {
            Ok(a) => Arc::new(a),
            Err(_) => return TestResult::Skip("new_for_user failed"),
        };
        let id = aspace.identity();
        drop_address_space(id);
        // The anchor stand-in, as in the cache tests: a dedicated
        // static whose address is this file's volume-anchored identity.
        static ANCHOR: AtomicU64 = AtomicU64::new(0);
        let identity = &ANCHOR as *const AtomicU64 as usize;
        let owner = Arc::new(ZapRaceOwner {
            size: AtomicU64::new(8192),
            generation: AtomicU64::new(11),
            store: IrqSafeSpinLock::new(alloc::vec![0xA1u8; 8192]),
            identity,
            zap_as: IrqSafeSpinLock::new(Some(Arc::clone(&aspace))),
            zap_base: AtomicU64::new(VB + 4096),
            zap_armed: core::sync::atomic::AtomicBool::new(true),
            zap_outcome: AtomicU64::new(0),
        });
        let ops: Arc<dyn FileOps> = owner.clone();
        register(
            id,
            VB,
            8192,
            0,
            Arc::clone(&ops),
            None,
            Some(FileWriteback {
                offset: 0,
                phys: alloc::vec![],
            }),
        );
        if aspace
            .map_region(narf_memory::Region {
                base: narf_memory::VirtAddr::new(VB),
                len: 8192,
                perms: narf_memory::RegionPerms::READ
                    | narf_memory::RegionPerms::WRITE
                    | narf_memory::RegionPerms::SHARED
                    | narf_memory::RegionPerms::EXTERNAL_REFS
                    | narf_memory::RegionPerms::FILE_DEMAND,
                phys: alloc::vec![].into(),
            })
            .is_err()
        {
            drop_address_space(id);
            return TestResult::Fail("map_region rejected the fixture region");
        }
        // The real hook (the same function the syscall layer installs).
        let _ = narf_memory::install_file_fault_hook(demand_frame);

        let slot_of = |index: usize| {
            aspace
                .lookup(narf_memory::VirtAddr::new(VB))
                .and_then(|r| r.phys.get(index).copied())
        };
        let writeback_slot_of = |index: usize| {
            existing_mapping_owners(id).and_then(|bucket| {
                bucket
                    .lock()
                    .iter()
                    .find(|mapping| mapping.base == VB)
                    .and_then(|mapping| mapping.writeback.as_ref()?.phys.get(index).copied())
            })
        };

        // The straddling fault. It returns Ok — finish refusal is the
        // fault path's silent drop, with SIGBUS deferred to the retry —
        // but nothing may be left published behind it.
        // SAFETY: live user root, paging enabled.
        let first = unsafe { aspace.demand_alloc_page(narf_memory::VirtAddr::new(VB + 4096)) };
        let zap_outcome = owner.zap_outcome.load(Ordering::Relaxed);
        let slot_after = slot_of(1);
        let writeback_after = writeback_slot_of(1);
        // The fetched frame's cache hold must be balanced: either the
        // idle page was retired outright, or it sits with zero mappings.
        let hold_balanced = {
            let pages = SHARED_FILE_PAGES.lock();
            match pages.by_file.get(&SharedFileKey {
                file: SharedFileIdentity {
                    device: 0,
                    anchor: identity,
                },
                offset: 4096,
            }) {
                None => true,
                Some(phys) => pages
                    .by_phys
                    .get(phys)
                    .is_some_and(|page| page.mappings == 0),
            }
        };
        // While the file stays shrunk, the same fault refuses at EOF:
        // the SIGBUS shape, and still nothing published.
        // SAFETY: as above.
        let refault = unsafe { aspace.demand_alloc_page(narf_memory::VirtAddr::new(VB + 4096)) };
        let slot_refault = slot_of(1);

        // Regrow with current content (the write a user would land
        // before touching the range again).
        {
            let mut store = owner.store.lock();
            store[4096..].fill(0xB2);
        }
        owner.generation.fetch_add(1, Ordering::Release);
        owner.size.store(8192, Ordering::Release);
        // SAFETY: as above.
        let regrown = unsafe { aspace.demand_alloc_page(narf_memory::VirtAddr::new(VB + 4096)) };
        let slot_regrown = slot_of(1);
        let regrown_bytes_ok = slot_regrown.is_some_and(|phys| {
            phys.raw() != 0 && {
                // SAFETY: `phys` is the frame the mapping now holds.
                let bytes = unsafe { core::slice::from_raw_parts(phys.kernel_ptr::<u8>(), 4096) };
                bytes.iter().all(|&b| b == 0xB2)
            }
        });
        let writeback_regrown = writeback_slot_of(1);
        // A flush over the row must not push anything stale over the
        // current content.
        let flush_ok = existing_mapping_owners(id)
            .and_then(|bucket| {
                bucket
                    .lock()
                    .iter()
                    .find(|mapping| mapping.base == VB)
                    .and_then(|mapping| mapping.writeback.clone())
            })
            .is_some_and(|_recorded| flush_current_file(&ops).is_ok());
        let store_intact = {
            let store = owner.store.lock();
            store[4096..].iter().all(|&b| b == 0xB2)
        };

        drop_address_space(id);
        drop(aspace);

        if first != Ok(()) {
            return TestResult::Fail("the straddled fault did not take the silent-drop outcome");
        }
        if zap_outcome != 1 {
            return TestResult::Fail("the mid-fill zap did not run and retain the region");
        }
        if slot_after.is_some_and(|phys| phys.raw() != 0) {
            return TestResult::Fail("the straddled fault left its pre-shrink frame resident");
        }
        if writeback_after.is_some_and(|phys| phys.raw() != 0) {
            return TestResult::Fail("the cancelled fill left a dangling writeback slot");
        }
        if !hold_balanced {
            return TestResult::Fail("the cancelled fill's cache hold was not balanced");
        }
        if refault != Err(AddressSpaceError::Bus) {
            return TestResult::Fail("a fault past the shrunk EOF was not refused as SIGBUS");
        }
        if slot_refault.is_some_and(|phys| phys.raw() != 0) {
            return TestResult::Fail("the refused fault left a frame behind");
        }
        if regrown != Ok(()) || !regrown_bytes_ok {
            return TestResult::Fail("the regrown range does not serve the file's current bytes");
        }
        if writeback_regrown != slot_regrown || slot_regrown.is_none_or(|phys| phys.raw() == 0) {
            return TestResult::Fail("the healthy fault did not record its writeback frame");
        }
        if !flush_ok || !store_intact {
            return TestResult::Fail("a flush after the interleave disturbed current content");
        }
        TestResult::Pass
    }

    kernel_test_in!("userspace", smoke_mapped_file_zap_cancels_straddling_fill);

    fn smoke_mapped_file_shared_relocation_mirrors_all_outcomes() -> TestResult {
        const ADDRESS_SPACE: u64 = u64::MAX - 16;
        const SOURCE: u64 = 0x20_000;
        const TARGET: u64 = 0x40_000;
        const DESTINATION: u64 = 0x60_000;
        drop_address_space(ADDRESS_SPACE);
        let owner: Arc<dyn FileOps> = Arc::new(FixedRemapOwner);
        register(
            ADDRESS_SPACE,
            SOURCE,
            0x4000,
            0x80_000,
            Arc::clone(&owner),
            None,
            Some(FileWriteback {
                offset: 0x80_000,
                phys: alloc::vec![PhysAddr::new(0x11_000), PhysAddr::new(0x12_000),],
            }),
        );
        register(
            ADDRESS_SPACE,
            TARGET,
            0x3000,
            0,
            Arc::clone(&owner),
            None,
            None,
        );

        let late =
            publish_owner_relocation(ADDRESS_SPACE, SOURCE, 0x4000, TARGET, 0x2000, true, || {
                Err::<(), _>(narf_memory::FixedRelocationError {
                    error: AddressSpaceError::AllocationFailed,
                    target_punched: true,
                    source_shrunk: true,
                })
            });
        let after_failure = existing_mapping_owners(ADDRESS_SPACE)
            .map(|bucket| {
                let mut rows = bucket
                    .lock()
                    .iter()
                    .map(|mapping| (mapping.base, mapping.len))
                    .collect::<Vec<_>>();
                rows.sort_unstable();
                rows
            })
            .unwrap_or_default();
        let moved = publish_owner_relocation(
            ADDRESS_SPACE,
            SOURCE,
            0x2000,
            DESTINATION,
            0x3000,
            false,
            || Ok(()),
        );
        let destination = existing_mapping_owners(ADDRESS_SPACE).and_then(|bucket| {
            bucket
                .lock()
                .iter()
                .find(|mapping| mapping.base == DESTINATION)
                .map(|mapping| {
                    (
                        mapping.len,
                        mapping.file_offset,
                        mapping
                            .writeback
                            .as_ref()
                            .map(|writeback| (writeback.offset, writeback.phys.clone())),
                    )
                })
        });
        drop_address_space(ADDRESS_SPACE);
        if late
            != Err(narf_memory::FixedRelocationError {
                error: AddressSpaceError::AllocationFailed,
                target_punched: true,
                source_shrunk: true,
            })
            || after_failure != alloc::vec![(SOURCE, 0x2000), (TARGET + 0x2000, 0x1000)]
            || moved != Ok(())
            || destination
                != Some((
                    0x3000,
                    0x80_000,
                    Some((
                        0x80_000,
                        alloc::vec![PhysAddr::new(0x11_000), PhysAddr::new(0x12_000),],
                    )),
                ))
        {
            return TestResult::Fail("shared relocation owner state diverged from memory");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "userspace",
        smoke_mapped_file_shared_relocation_mirrors_all_outcomes
    );

    fn smoke_mapped_file_alias_slices_owner_and_is_failure_atomic() -> TestResult {
        const ADDRESS_SPACE: u64 = u64::MAX - 17;
        const SOURCE: u64 = 0x10_000;
        const ALIAS: u64 = 0x40_000;
        const FIXED: u64 = 0x80_000;
        const EARLY_TARGET: u64 = 0xc0_000;
        const POST_TARGET: u64 = 0x100_000;
        drop_address_space(ADDRESS_SPACE);
        let owner: Arc<dyn FileOps> = Arc::new(FixedRemapOwner);
        register(
            ADDRESS_SPACE,
            SOURCE,
            0x4000,
            0x20_000,
            Arc::clone(&owner),
            None,
            Some(FileWriteback {
                offset: 0x20_000,
                phys: alloc::vec![
                    PhysAddr::new(0x11_000),
                    PhysAddr::new(0x12_000),
                    PhysAddr::new(0x13_000),
                    PhysAddr::new(0x14_000),
                ],
            }),
        );

        // This is the owner operation needed by legacy old_len==0 shared
        // duplication: `len` is the new alias length and old_addr may start
        // inside the source VMA.
        let alias =
            publish_owner_alias(ADDRESS_SPACE, SOURCE + 0x1000, ALIAS, 0x2000, false, || {
                Ok(7u64)
            });
        let alias_ok = existing_mapping_owners(ADDRESS_SPACE).is_some_and(|bucket| {
            let owners = bucket.lock();
            owners.iter().any(|mapping| {
                mapping.base == ALIAS
                    && mapping.len == 0x2000
                    && mapping.file_offset == 0x21_000
                    && mapping.writeback.as_ref().is_some_and(|writeback| {
                        writeback.offset == 0x21_000
                            && writeback.phys
                                == alloc::vec![PhysAddr::new(0x12_000), PhysAddr::new(0x13_000),]
                    })
            })
        });
        if alias != Ok(7) || !alias_ok {
            drop_address_space(ADDRESS_SPACE);
            return TestResult::Fail("shared remap owner alias used the wrong file slice");
        }

        // A successful fixed alias must split the replaced owner and insert
        // the destination row without any allocation after memory succeeds.
        register(
            ADDRESS_SPACE,
            FIXED - 0x1000,
            0x3000,
            0x30_000,
            Arc::clone(&owner),
            None,
            None,
        );
        let fixed = publish_owner_alias(ADDRESS_SPACE, SOURCE, FIXED, 0x1000, true, || Ok(()));

        register(
            ADDRESS_SPACE,
            EARLY_TARGET,
            0x1000,
            0x40_000,
            Arc::clone(&owner),
            None,
            None,
        );
        let early = publish_owner_alias(ADDRESS_SPACE, SOURCE, EARLY_TARGET, 0x1000, true, || {
            Err::<(), _>(narf_memory::FixedRelocationError {
                error: AddressSpaceError::LockLimit,
                target_punched: false,
                source_shrunk: false,
            })
        });

        register(
            ADDRESS_SPACE,
            POST_TARGET,
            0x1000,
            0x50_000,
            Arc::clone(&owner),
            None,
            None,
        );
        let post = publish_owner_alias(ADDRESS_SPACE, SOURCE, POST_TARGET, 0x1000, true, || {
            Err::<(), _>(narf_memory::FixedRelocationError {
                error: AddressSpaceError::AllocationFailed,
                target_punched: true,
                source_shrunk: false,
            })
        });
        let (fixed_prefix, fixed_alias, fixed_suffix, early_preserved, post_removed) =
            existing_mapping_owners(ADDRESS_SPACE)
                .map(|bucket| {
                    let owners = bucket.lock();
                    (
                        owners.iter().any(|mapping| mapping.base == FIXED - 0x1000),
                        owners.iter().any(|mapping| mapping.base == FIXED),
                        owners.iter().any(|mapping| mapping.base == FIXED + 0x1000),
                        owners.iter().any(|mapping| mapping.base == EARLY_TARGET),
                        !owners.iter().any(|mapping| mapping.base == POST_TARGET),
                    )
                })
                .unwrap_or_default();
        drop_address_space(ADDRESS_SPACE);
        if fixed != Ok(())
            || early
                != Err(narf_memory::FixedRelocationError {
                    error: AddressSpaceError::LockLimit,
                    target_punched: false,
                    source_shrunk: false,
                })
            || post
                != Err(narf_memory::FixedRelocationError {
                    error: AddressSpaceError::AllocationFailed,
                    target_punched: true,
                    source_shrunk: false,
                })
            || !fixed_prefix
            || !fixed_alias
            || !fixed_suffix
            || !early_preserved
            || !post_removed
        {
            return TestResult::Fail("owner alias did not mirror the typed memory outcome");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "userspace/mapped_file",
        smoke_mapped_file_alias_slices_owner_and_is_failure_atomic
    );

    fn smoke_mapped_file_alias_rejects_owner_gaps_and_ambiguity() -> TestResult {
        const GAP_AS: u64 = u64::MAX - 16;
        const OVERLAP_AS: u64 = u64::MAX - 15;
        const SOURCE: u64 = 0x20_000;
        const DESTINATION: u64 = 0x60_000;
        drop_address_space(GAP_AS);
        drop_address_space(OVERLAP_AS);
        let owner: Arc<dyn FileOps> = Arc::new(FixedRemapOwner);

        register(GAP_AS, SOURCE, 0x1000, 0, Arc::clone(&owner), None, None);
        register(
            GAP_AS,
            SOURCE + 0x2000,
            0x1000,
            0x2000,
            Arc::clone(&owner),
            None,
            None,
        );
        let gap_publish_calls = AtomicUsize::new(0);
        let gap = publish_owner_alias(GAP_AS, SOURCE, DESTINATION, 0x3000, false, || {
            gap_publish_calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });

        register(
            OVERLAP_AS,
            SOURCE,
            0x2000,
            0,
            Arc::clone(&owner),
            None,
            None,
        );
        register(
            OVERLAP_AS,
            SOURCE + 0x1000,
            0x1000,
            0x1000,
            Arc::clone(&owner),
            None,
            None,
        );
        let overlap_publish_calls = AtomicUsize::new(0);
        let overlap = publish_owner_alias(OVERLAP_AS, SOURCE, DESTINATION, 0x2000, false, || {
            overlap_publish_calls.fetch_add(1, Ordering::Relaxed);
            Ok(())
        });
        let owners_preserved = owner_count(GAP_AS) == 2 && owner_count(OVERLAP_AS) == 2;
        drop_address_space(GAP_AS);
        drop_address_space(OVERLAP_AS);
        if gap
            != Err(narf_memory::FixedRelocationError {
                error: AddressSpaceError::Unmapped,
                target_punched: false,
                source_shrunk: false,
            })
            || overlap
                != Err(narf_memory::FixedRelocationError {
                    error: AddressSpaceError::Overlap,
                    target_punched: false,
                    source_shrunk: false,
                })
            || gap_publish_calls.load(Ordering::Relaxed) != 0
            || overlap_publish_calls.load(Ordering::Relaxed) != 0
            || !owners_preserved
        {
            return TestResult::Fail(
                "owner alias accepted incomplete or ambiguous source coverage",
            );
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "userspace/mapped_file",
        smoke_mapped_file_alias_rejects_owner_gaps_and_ambiguity
    );

    fn smoke_shared_file_pending_publications_do_not_free_peer_page() -> TestResult {
        let ops: Arc<dyn FileOps> = Arc::new(TestOwner);
        let first_candidate = match narf_memory::alloc_frame() {
            Ok(frame) => frame.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        let second_candidate = match narf_memory::alloc_frame() {
            Ok(frame) => frame.start_address(),
            Err(_) => {
                narf_memory::free_frame(narf_memory::PhysFrame::new(first_candidate));
                return TestResult::Skip("frame allocator drained");
            }
        };
        let (first_phys, first) =
            publish_shared_file_pages(&ops, 0x7fff_0000, alloc::vec![first_candidate], None);
        let (second_phys, second) =
            publish_shared_file_pages(&ops, 0x7fff_0000, alloc::vec![second_candidate], None);
        if first_phys != second_phys || first_phys != alloc::vec![first_candidate] {
            return TestResult::Fail("overlapping mapper did not select canonical page");
        }

        drop(first);
        let still_pending =
            SHARED_FILE_PAGES.lock().by_phys.values().any(|page| {
                page.phys == first_candidate && page.pending == 1 && page.mappings == 0
            });
        if !still_pending {
            return TestResult::Fail("first abort freed a peer's pending canonical page");
        }

        if !retain_shared_file_page(first_candidate.raw()) {
            return TestResult::Fail("pending canonical page could not become mapped");
        }
        second.commit();
        let committed =
            SHARED_FILE_PAGES.lock().by_phys.values().any(|page| {
                page.phys == first_candidate && page.pending == 0 && page.mappings == 1
            });
        if !committed {
            return TestResult::Fail("publication commit did not transfer pending hold");
        }
        if !release_shared_file_page(first_candidate.raw())
            || SHARED_FILE_PAGES
                .lock()
                .by_phys
                .values()
                .any(|page| page.phys == first_candidate)
        {
            return TestResult::Fail("last mapping did not reclaim canonical page once");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "userspace/perf",
        smoke_shared_file_pending_publications_do_not_free_peer_page
    );

    fn smoke_shared_file_idle_cache_requires_current_generation() -> TestResult {
        const OFFSET: u64 = 0x7ffe_0000;
        let owner = Arc::new(CacheableOwner {
            generation: AtomicU64::new(1),
        });
        let ops: Arc<dyn FileOps> = owner.clone();
        let first_candidate = match narf_memory::alloc_frame() {
            Ok(frame) => frame.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        let (first_phys, first) =
            publish_shared_file_pages(&ops, OFFSET, alloc::vec![first_candidate], Some(1));
        let first_canonical = first_phys == alloc::vec![first_candidate];
        let first_retained = retain_shared_file_page(first_candidate.raw());
        first.commit();
        let first_released = release_shared_file_page(first_candidate.raw());

        let hit = reserve_cached_shared_file_pages(&ops, OFFSET, 1);
        let hit_same = hit
            .as_ref()
            .is_some_and(|(phys, _)| phys == &alloc::vec![first_candidate]);
        if let Some((phys, publication)) = hit {
            let _ = retain_shared_file_page(phys[0].raw());
            publication.commit();
            let _ = release_shared_file_page(phys[0].raw());
        }

        owner.generation.store(2, Ordering::Release);
        let stale_rejected = reserve_cached_shared_file_pages(&ops, OFFSET, 1).is_none();
        let second_candidate = match narf_memory::alloc_frame() {
            Ok(frame) => frame.start_address(),
            Err(_) => {
                let retired = SHARED_FILE_PAGES.lock().remove_phys(first_candidate.raw());
                if let Some(page) = retired {
                    narf_memory::free_frame(narf_memory::PhysFrame::new(page.phys));
                }
                return TestResult::Skip("frame allocator drained");
            }
        };
        let (second_phys, second) =
            publish_shared_file_pages(&ops, OFFSET, alloc::vec![second_candidate], Some(2));
        let generation_replaced = second_phys == alloc::vec![second_candidate];
        let second_retained = retain_shared_file_page(second_candidate.raw());
        second.commit();
        let second_released = release_shared_file_page(second_candidate.raw());
        let retired = SHARED_FILE_PAGES.lock().remove_phys(second_candidate.raw());
        let retired_final = retired.is_some();
        if let Some(page) = retired {
            narf_memory::free_frame(narf_memory::PhysFrame::new(page.phys));
        }

        if !first_canonical
            || !first_retained
            || !first_released
            || !hit_same
            || !stale_rejected
            || !generation_replaced
            || !second_retained
            || !second_released
            || !retired_final
        {
            return TestResult::Fail("idle cache reused a stale shared-file generation");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "userspace/perf",
        smoke_shared_file_idle_cache_requires_current_generation
    );

    /// Two opens of one generation-disciplined file, modelled the way
    /// the FAT/minix drivers behave: distinct owner objects reporting
    /// one volume-anchored identity and one shared generation counter.
    struct AnchoredOwner {
        device: u64,
        identity: usize,
        generation: Arc<AtomicU64>,
    }

    fn smoke_shared_file_cache_separates_recycled_filesystem_identity() -> TestResult {
        static ANCHOR: AtomicU64 = AtomicU64::new(0);
        let identity = &ANCHOR as *const _ as usize;
        let generation = Arc::new(AtomicU64::new(7));
        let open1: Arc<dyn FileOps> = Arc::new(AnchoredOwner {
            device: 0x12340001,
            identity,
            generation: generation.clone(),
        });
        let candidate = match narf_memory::alloc_frame() {
            Ok(f) => f.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        // SAFETY: newly allocated frame is exclusively owned by this fixture.
        unsafe {
            core::ptr::write_bytes(candidate.kernel_mut_ptr::<u8>(), 0x51, 4096);
        }
        let (_, publication) =
            publish_shared_file_pages(&open1, 0, alloc::vec![candidate], Some(7));
        publication.commit();
        drop(open1);
        let other: Arc<dyn FileOps> = Arc::new(AnchoredOwner {
            device: 0x12340002,
            identity,
            generation,
        });
        // Same recycled anchor, offset and generation; different superblock.
        let collision = reserve_cached_shared_file_pages(&other, 0, 1).is_some();
        let retired = SHARED_FILE_PAGES.lock().remove_phys(candidate.raw());
        if let Some(page) = retired {
            narf_memory::free_frame(narf_memory::PhysFrame::new(page.phys));
        }
        if collision {
            TestResult::Fail("different filesystem reused stale mapped data")
        } else {
            TestResult::Pass
        }
    }
    kernel_test_in!(
        "syscall_abi/filemap",
        smoke_shared_file_cache_separates_recycled_filesystem_identity
    );

    impl FileOps for AnchoredOwner {
        fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
            Box::pin(async { Ok(0) })
        }

        fn write<'a>(&'a self, _offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
            Box::pin(async move { Ok(buf.len()) })
        }

        fn stat(&self) -> Stat {
            Stat {
                size: 0,
                blocks: 0,
                mode: Mode::FILE_RW,
                mtime_cycles: 0,
            }
        }

        fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
            narf_filesystem::InodeAttrs {
                dev: self.device,
                ..Default::default()
            }
        }

        fn mmap_cache_generation(&self) -> Option<u64> {
            Some(self.generation.load(Ordering::Acquire))
        }

        fn mmap_backing_identity(&self) -> usize {
            self.identity
        }
    }

    /// Cross-open retention (issue #679): a generation-carrying page
    /// is retained for its *file*, so a second open reuses it after
    /// the publishing open — the only holder of the recording
    /// `FileOps` object — is gone. A generation-less page keeps the
    /// old rule and retires with its owner.
    fn smoke_shared_file_cache_survives_publisher_close() -> TestResult {
        const OFFSET: u64 = 0x7ffd_0000;
        // The anchor stand-in: a dedicated static whose address plays
        // the volume anchor's role (stable, unique, never a node).
        static ANCHOR: AtomicU64 = AtomicU64::new(0);
        let identity = &ANCHOR as *const AtomicU64 as usize;
        let generation = Arc::new(AtomicU64::new(7));

        let first_candidate = match narf_memory::alloc_frame() {
            Ok(frame) => frame.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        let open1: Arc<dyn FileOps> = Arc::new(AnchoredOwner {
            device: 0,
            identity,
            generation: Arc::clone(&generation),
        });
        let (first_phys, first) =
            publish_shared_file_pages(&open1, OFFSET, alloc::vec![first_candidate], Some(7));
        let first_canonical = first_phys == alloc::vec![first_candidate];
        let first_retained = retain_shared_file_page(first_candidate.raw());
        first.commit();
        // Close the publishing open before the mapping is released:
        // the recording file object is gone entirely.
        drop(open1);
        let first_released = release_shared_file_page(first_candidate.raw());
        let retained_after_close = SHARED_FILE_PAGES
            .lock()
            .by_phys
            .values()
            .any(|page| page.phys == first_candidate);

        // A fresh open of the same file (a new object, same anchored
        // identity and generation) must reuse the retained page.
        let open2: Arc<dyn FileOps> = Arc::new(AnchoredOwner {
            device: 0,
            identity,
            generation: Arc::clone(&generation),
        });
        let hit = reserve_cached_shared_file_pages(&open2, OFFSET, 1);
        let hit_same = hit
            .as_ref()
            .is_some_and(|(phys, _)| phys == &alloc::vec![first_candidate]);
        if let Some((phys, publication)) = hit {
            let _ = retain_shared_file_page(phys[0].raw());
            publication.commit();
            let _ = release_shared_file_page(phys[0].raw());
        }
        // A mutation through the file (a generation move) ends reuse.
        generation.store(8, Ordering::Release);
        let stale_rejected = reserve_cached_shared_file_pages(&open2, OFFSET, 1).is_none();
        let retired = SHARED_FILE_PAGES.lock().remove_phys(first_candidate.raw());
        let retired_final = retired.is_some();
        if let Some(page) = retired {
            narf_memory::free_frame(narf_memory::PhysFrame::new(page.phys));
        }
        if !first_canonical
            || !first_retained
            || !first_released
            || !retained_after_close
            || !hit_same
            || !stale_rejected
            || !retired_final
        {
            return TestResult::Fail(
                "retained page did not survive its publishing open for the next open",
            );
        }

        // The generation-less regime is unchanged: a page whose owner
        // is gone retires at release, because its identity is only an
        // object address.
        let plain_candidate = match narf_memory::alloc_frame() {
            Ok(frame) => frame.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        let plain: Arc<dyn FileOps> = Arc::new(TestOwner);
        let (plain_phys, plain_pub) =
            publish_shared_file_pages(&plain, OFFSET, alloc::vec![plain_candidate], None);
        let plain_canonical = plain_phys == alloc::vec![plain_candidate];
        let plain_retained = retain_shared_file_page(plain_candidate.raw());
        plain_pub.commit();
        drop(plain);
        let plain_released = release_shared_file_page(plain_candidate.raw());
        let plain_gone = !SHARED_FILE_PAGES
            .lock()
            .by_phys
            .values()
            .any(|page| page.phys == plain_candidate);
        if !plain_canonical || !plain_retained || !plain_released || !plain_gone {
            return TestResult::Fail("generation-less page survived the death of its only owner");
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "userspace/perf",
        smoke_shared_file_cache_survives_publisher_close
    );

    /// A page of a file that only mappings brought in counts as mapped, as dirty and as
    /// being written on its node (`nr_mapped`, `nr_dirty`, `nr_writeback`), like one of a
    /// filesystem's own cache.
    fn smoke_shared_file_pages_count_on_their_node() -> TestResult {
        use narf_memory::vmstat::{node_pages, NodeItem};

        const OFFSET: u64 = 0x7ffa_0000;
        static ANCHOR: AtomicU64 = AtomicU64::new(0);
        let candidate = match narf_memory::alloc_frame() {
            Ok(frame) => frame.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        let node = narf_memory::frame::node_for_phys(candidate.raw());
        let counts = || {
            [
                NodeItem::FileMapped,
                NodeItem::FileDirty,
                NodeItem::FileWriteback,
            ]
            .map(|item| node_pages(Some(node), item))
        };
        let file: Arc<dyn FileOps> = Arc::new(AnchoredOwner {
            device: 0,
            identity: &ANCHOR as *const AtomicU64 as usize,
            generation: Arc::new(AtomicU64::new(7)),
        });
        let before = counts();
        let (_, publication) =
            publish_shared_file_pages(&file, OFFSET, alloc::vec![candidate], Some(7));
        let retained = retain_shared_file_page(candidate.raw());
        publication.commit();
        let mapped = counts();
        let released = release_shared_file_page(candidate.raw());
        let mut seen = [[0u64; 3]; 2];
        // The flusher finds nothing to do for the page while the cache is locked.
        let retired = {
            let mut pages = SHARED_FILE_PAGES.lock();
            if let Some(page) = pages.by_phys.get_mut(&candidate.raw()) {
                page.dirty = true;
                page.count();
                seen[0] = counts();
                page.dirty = false;
                page.wb_pins = 1;
                page.count();
                seen[1] = counts();
                page.wb_pins = 0;
            }
            pages.remove_phys(candidate.raw())
        };
        let gone = retired.is_some();
        if gone {
            narf_memory::free_frame(narf_memory::PhysFrame::new(candidate));
        }
        if !retained || !released || !gone {
            return TestResult::Fail("the page of the test did not get into the cache");
        }
        let [at_first, dirty_at_first, written_at_first] = before;
        if mapped != [at_first + 1, dirty_at_first, written_at_first] {
            return TestResult::Fail("a mapped page of a file is not in nr_mapped");
        }
        if seen[0] != [at_first, dirty_at_first + 1, written_at_first] {
            return TestResult::Fail("a dirty page of a file is not in nr_dirty");
        }
        if seen[1] != [at_first, dirty_at_first, written_at_first + 1] {
            return TestResult::Fail("a page that is being written is not in nr_writeback");
        }
        if counts() != before {
            return TestResult::Fail("a page that is gone is still counted");
        }
        TestResult::Pass
    }

    kernel_test_in!("userspace", smoke_shared_file_pages_count_on_their_node);

    /// Build the minimal ISO 9660 image the driver crate's own
    /// tests use (PVD at sector 16, terminator at 17, root
    /// directory at 18, `TEST.TXT;1` contents at 20), so the test
    /// below can mount a real immutable filesystem in userspace.
    fn iso681_image() -> alloc::vec::Vec<u8> {
        const SECTOR: usize = 2048;
        fn be_le32(buf: &mut [u8], off: usize, v: u32) {
            buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
            buf[off + 4..off + 8].copy_from_slice(&v.to_be_bytes());
        }
        fn be_le16(buf: &mut [u8], off: usize, v: u16) {
            buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
            buf[off + 2..off + 4].copy_from_slice(&v.to_be_bytes());
        }
        fn record(
            dst: &mut [u8],
            off: usize,
            extent: u32,
            len: u32,
            flags: u8,
            id: &[u8],
        ) -> usize {
            let mut total = 33 + id.len();
            if total % 2 != 0 {
                total += 1;
            }
            dst[off] = total as u8;
            be_le32(dst, off + 2, extent);
            be_le32(dst, off + 10, len);
            dst[off + 25] = flags;
            be_le16(dst, off + 28, 1);
            dst[off + 32] = id.len() as u8;
            dst[off + 33..off + 33 + id.len()].copy_from_slice(id);
            total
        }
        let payload: &[u8] = b"narf-iso\n";
        let mut img = alloc::vec![0u8; SECTOR * 24];
        let root_off = 18 * SECTOR;
        let mut cursor = 0usize;
        cursor += record(&mut img[root_off..], cursor, 18, SECTOR as u32, 2, &[0x00]);
        cursor += record(&mut img[root_off..], cursor, 18, SECTOR as u32, 2, &[0x01]);
        let _ = record(
            &mut img[root_off..],
            cursor,
            20,
            payload.len() as u32,
            0,
            b"TEST.TXT;1",
        );
        let pvd = 16 * SECTOR;
        img[pvd] = 1;
        img[pvd + 1..pvd + 6].copy_from_slice(b"CD001");
        img[pvd + 6] = 1;
        be_le32(&mut img, pvd + 80, 24);
        be_le16(&mut img, pvd + 120, 1);
        be_le16(&mut img, pvd + 124, 1);
        be_le16(&mut img, pvd + 128, SECTOR as u16);
        let _ = record(&mut img, pvd + 156, 18, SECTOR as u32, 2, &[0x00]);
        img[pvd + 881] = 1;
        let term = 17 * SECTOR;
        img[term] = 0xFF;
        img[term + 1..term + 6].copy_from_slice(b"CD001");
        img[term + 6] = 1;
        let data_off = 20 * SECTOR;
        img[data_off..data_off + payload.len()].copy_from_slice(payload);
        img
    }

    /// End-to-end cross-open retention with a REAL driver (#681):
    /// two lookups of one ISO 9660 file are two node objects; a page
    /// published under the first open must be reservable through the
    /// second — the property the constant generation + stable
    /// backing identity exist to provide, and the one that silently
    /// never engaged while these filesystems reported no generation
    /// and per-open identities.
    fn smoke_shared_file_iso9660_cross_open_retention() -> TestResult {
        use narf_filesystem::FsInstance as _;

        const OFFSET: u64 = 0x7ffd_0000;
        let device = narf_block::ram::RamBlockDevice::from_image(2048, iso681_image());
        let volume = match crate::handlers::poll_io_to_completion(
            narf_drivers_fs_iso9660::volume::Iso9660Volume::mount(
                device,
                narf_lib::id::DomainId::DRIVER_0,
            ),
        ) {
            Some(Ok(v)) => v,
            _ => return TestResult::Fail("mounting the test ISO image failed"),
        };
        let root = volume.root();
        let open1 = match crate::handlers::poll_io_to_completion(root.lookup_async("TEST.TXT")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("first lookup of TEST.TXT failed"),
        };
        let open2 = match crate::handlers::poll_io_to_completion(root.lookup_async("TEST.TXT")) {
            Some(Ok(f)) => f,
            _ => return TestResult::Fail("second lookup of TEST.TXT failed"),
        };
        // The #681 contract, on real driver nodes.
        let generation = match open1.mmap_cache_generation() {
            Some(g) => g,
            None => return TestResult::Fail("ISO file reports no cache generation"),
        };
        if open2.mmap_cache_generation() != Some(generation) {
            return TestResult::Fail("two opens disagree on the generation");
        }
        if open1.mmap_backing_identity() != open2.mmap_backing_identity() {
            return TestResult::Fail("two opens disagree on the backing identity");
        }

        let candidate = match narf_memory::alloc_frame() {
            Ok(frame) => frame.start_address(),
            Err(_) => return TestResult::Skip("frame allocator drained"),
        };
        let (published, publication) =
            publish_shared_file_pages(&open1, OFFSET, alloc::vec![candidate], Some(generation));
        let canonical = published == alloc::vec![candidate];
        let retained = retain_shared_file_page(candidate.raw());
        publication.commit();
        let released = release_shared_file_page(candidate.raw());

        // The second open must find the page the first published.
        let hit = reserve_cached_shared_file_pages(&open2, OFFSET, 1);
        let hit_same = hit
            .as_ref()
            .is_some_and(|(phys, _)| phys == &alloc::vec![candidate]);
        if let Some((phys, publication)) = hit {
            let _ = retain_shared_file_page(phys[0].raw());
            publication.commit();
            let _ = release_shared_file_page(phys[0].raw());
        }
        let retired = SHARED_FILE_PAGES.lock().remove_phys(candidate.raw());
        let retired_final = retired.is_some();
        if let Some(page) = retired {
            narf_memory::free_frame(narf_memory::PhysFrame::new(page.phys));
        }

        if !canonical || !retained || !released || !hit_same || !retired_final {
            return TestResult::Fail(
                "ISO 9660 page published under one open was not reservable under another",
            );
        }
        TestResult::Pass
    }

    kernel_test_in!(
        "userspace/perf",
        smoke_shared_file_iso9660_cross_open_retention
    );
}
