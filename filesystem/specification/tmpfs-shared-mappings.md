# Coherent shared mappings for tmpfs

Status: design, 2026-09-15. Implements the first of the tmpfs audit's
remaining gaps (`TMPFS_RAMFS_LINUX_COMPAT_AUDIT.md`, item 1).

## The gap

On Linux a tmpfs file's pages ARE its mapped pages. `shmem_get_folio`
returns a folio from the inode's `address_space`, `filemap_map_pages`
installs that same folio's page into the PTE, and `read`/`write` reach it
through the same `address_space`. There is exactly one copy of the data,
so every path sees every write immediately.

NARF's tmpfs stores file bytes as slab allocations (`Box<[u8]>` per 4-KiB
page) and advertises `FileOps::mmap_cache_generation`, which routes
`mmap(MAP_SHARED)` onto the generic fallback in
`userspace/src/mapped_file.rs`. That path allocates a *separate* physical
frame per `(file, offset)`, copies the file's bytes in on first fault, and
copies them back on `msync`/`fsync`. Two consequences, both observable:

  * a store through the mapping is invisible to `read(2)` until an
    explicit `msync`/`fsync`; and
  * a `write(2)` is invisible to an already-faulted mapping, forever —
    the mapped frame is never refreshed.

That is not what `mmap(MAP_SHARED)` means. It affects every `MAP_SHARED`
mapping of a tmpfs FILE: `shm_open` + `mmap` (POSIX shared memory lives on
`/dev/shm`), and anything that maps a file on `/tmp` or `/run`.

It did not affect `memfd_create`, which at the time had a backing type of its
own that allocated every page up front. Since then a memfd is a `MemFile` too
(`memfs::new_shmem_file`), so everything below holds for it, sparseness
included.

## What already exists

The extension point is present and documented; tmpfs simply does not use
it. `FileOps` offers three mmap strategies:

| method | shape | used by |
| --- | --- | --- |
| `mmap_frames` | answered once at `mmap` time; a snapshot | device BARs, perf rings |
| `mmap_fault` | answered per page from the fault handler; **tracks the file** | BPF arenas |
| `mmap_cache_generation` | generic copy + writeback | tmpfs today |

`mmap_fault`'s contract is exactly the one wanted here: the frame is
mapped **borrowed** (`RegionPerms::SHARED`, so `munmap` and teardown clear
PTEs and free nothing), "the file owns it, and must keep owning it for as
long as any mapping of the file can exist", and the mapping-held
`TcbArc<dyn FileOps>` in `mapped_file` is what guarantees that.

`sys_mmap` reaches that path only for `MAP_SHARED` (`if fd >= 0 && flags &
MAP_SHARED != 0`), so `MAP_PRIVATE` file mappings keep the copy semantics
they must have, with no extra work.

## Design

**1. tmpfs pages become owned physical frames.** `FileData.pages` changes
from `BTreeMap<u64, Box<[u8]>>` to a map of an RAII frame wrapper that
allocates with `narf_memory::frame::alloc_frame` and frees on drop. File
data is read and written through `PhysAddr::kernel_ptr`, which is the
direct map, so the change is confined to how a page is allocated and
addressed — not to the sparse-map structure, the block accounting, or the
quota charge.

**2. `MemFile` implements `mmap_fault`.** It materialises the page at
`offset` — charging blocks and quota exactly as a write does, so a mapping
cannot outflank `size=` — and returns its frame. Idempotent per offset, as
the contract requires: a second call finds the page already present.

**3. `MemFile` stops advertising `mmap_cache_generation`.** That is the
flag `sys_mmap` tests to decide between the generic copy path and the
device/demand path, so removing it is what flips tmpfs onto the coherent
one. The generation counter itself disappears with it.

Coherence then falls out of there being one copy: a store through the
mapping IS the file's byte, and a `write(2)` lands in the page the mapping
already has.

## Truncate under a live mapping

Each mapping has a reference to the frame, from the fault that asks the file for the page
(`narf_memory::shmem::ShmemPage::map`) until the page is unmapped
(`shmem::release_mapping`, through the hooks of `EXTERNAL_REFS` regions). So the file can
let go of a page at any time, and the frame is free when the last of them has. A `fork`
gives the child no page of its mappings, and `MADV_DONTNEED` and `MADV_GUARD_INSTALL` take
them from one: the next fault asks the file again.

`truncate` and hole punch revoke the mappings of the range
(`unmap_mapping_range`), take the pages out of the file, and give their blocks back. A fault
that had found a page just before can have mapped it after the revoke, so what was taken out
is revoked again until nobody has it mapped. An access after that asks the file: past the end
it is a SIGBUS, and in a hole it gets a new page.

## Verification

  * the coherence both ways: a `write(2)` visible through an existing
    mapping, and a store through the mapping visible to `read(2)` with no
    `msync`;
  * two independent mappings of one memfd observing each other's stores —
    the `memfd_create` + `mmap` shape directly;
  * a page faulted in after the mapping was created (the mapping tracks
    the file, which `mmap_frames` could not do);
  * block accounting and `ENOSPC` reached through `mmap_fault`, not only
    through `write`;
  * a punched page is no longer charged, and its frame lives until the last
    mapping lets go of it.

Each new smoke is run against a deliberately stubbed mechanism first and
required to fail with the expected message.

End-to-end, through the real syscall path rather than the trait:
`verification/data/musl-demo/tmpfs_share_smoke_x86_64.c` opens a file on
`/tmp`, maps it `MAP_SHARED` twice, and checks all four properties from a
plain C program. It passes on the host's real Linux kernel — every
assertion in it is a Linux semantic, so a failure there would mean the
test is wrong — and on NARF. Re-advertising `mmap_cache_generation` to
route `MAP_SHARED` back onto the private-copy path makes it fail with
`mapped store not visible to read(2)`, which is what establishes both that
the smoke discriminates and that the defect was reachable from ordinary
userspace rather than only in theory.
