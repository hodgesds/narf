// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! BPF map storage window: BPF-keyed pages for map bytes.
//!
//! Map storage used to be general-heap `Vec`s — FRAME-keyed, reachable
//! from every domain scope that leaves FRAME open, which is all of
//! them. The cross-domain map-sharing decision (see
//! `bpf/specification/domain-confinement.md` §5) is Frame-mediated
//! copy, not a shared-read key: there is no free key to spend on
//! sharing (the 16-key budget is full, and a key every scope may read
//! is ambient access by another name), and every native consumer of a
//! map already reaches it through a copy-based accessor
//! (`BpfMapOps`, `devmap_lookup`, `consume_one`, …), never a borrowed
//! pointer into the value bytes. So the bytes live here, keyed to
//! `DomainId::BPF`, and the accessors enter the BPF scope for the
//! copy. A consumer in another domain gets the value by mediation —
//! the accessor copies it out — and never by reaching the storage.
//!
//! Shape: one reserved kernel slot ([`MAP_STORE_L0_SLOT`], confined
//! to FRAME+BPF under PCID like the text/arena windows), extent
//! allocation at page granularity with a guard page after every
//! extent, frames mapped RW+NX with the BPF protection key on x86_64
//! (written into the leaf unconditionally: PK bits are inert until
//! `CR4.PKS` is set, so a page mapped before PKS goes live is already
//! keyed when it does — there is no re-key transition to miss) and
//! `ATTR_TAGGED` with the BPF domain's MTE tag on aarch64, the
//! returned pointer carrying the tag. The direct-map alias is keyed
//! too (`pageattr::set_pages_protection_key`, one batched all-CPU
//! flush per extent), so no FRAME-keyed alias of map bytes exists;
//! on aarch64 the granule tag is itself alias-complete. Freeing
//! clears the alias key before the frame returns to the buddy, and
//! leaks the frame rather than reuse it if the clear fails.
//!
//! Extent metadata is a fixed table in FRAME memory: allocation and
//! free run in whatever scope the map's last reference drops in, and
//! metadata in the BPF window would fault the FRAME-side free. Page
//! granularity wastes up to a page per array; map creation is a
//! syscall, not a hot path, and the guard page is worth more than
//! the packing.

use narf_lib::sync::IrqSafeSpinLock;

use crate::frame::PhysFrame;
use crate::VirtAddr;

/// PML4 (x86_64) / L0 (aarch64) slot holding the BPF map-storage
/// window. 273 text, 275 arena, 277 poke, 278 domain heap, 279
/// guarded stacks, 280 per-domain slab; 281 is the next free slot
/// and is reserved beside theirs at boot
/// (`bpf_text::reserve_kernel_slots`).
pub const MAP_STORE_L0_SLOT: usize = 281;
/// Base kernel VA of the window.
pub const MAP_STORE_BASE: u64 = 0xFFFF_8C80_0000_0000;
const _: () = assert!(
    ((MAP_STORE_BASE >> 39) & 0x1FF) as usize == MAP_STORE_L0_SLOT,
    "MAP_STORE_BASE does not decode to MAP_STORE_L0_SLOT"
);

const PAGE: u64 = 4096;
/// Window capacity in pages (512 GiB). VA only; pages are mapped
/// where an extent lands.
const WINDOW_PAGES: u64 = 1 << 27;
/// Live extents the fixed table tracks. Each map holds a handful
/// (one per storage array); overflow refuses the allocation, which
/// the caller reports as `ENOMEM`, never a shared-heap fallback.
const MAX_EXTENTS: usize = 4096;

#[derive(Copy, Clone)]
struct Extent {
    /// First page index in the window; `u64::MAX` = empty slot.
    start: u64,
    /// Mapped pages (the guard page after them is not counted).
    pages: u64,
    /// Whether the extent is live (vs a free run available for reuse).
    live: bool,
}

const EMPTY: Extent = Extent {
    start: u64::MAX,
    pages: 0,
    live: false,
};

struct State {
    extents: [Extent; MAX_EXTENTS],
    /// Bump cursor: first never-used page index.
    cursor: u64,
}

static STATE: IrqSafeSpinLock<State> = IrqSafeSpinLock::new(State {
    extents: [EMPTY; MAX_EXTENTS],
    cursor: 0,
});

/// Claim `pages` mapped pages plus a guard page, first-fit over free
/// runs, then the bump cursor. Returns the first page index.
fn claim(pages: u64) -> Option<u64> {
    let mut st = STATE.lock();
    // First-fit free run that fits pages + guard.
    for i in 0..MAX_EXTENTS {
        let e = st.extents[i];
        if e.start != u64::MAX && !e.live && e.pages >= pages {
            let start = e.start;
            if e.pages == pages {
                st.extents[i].live = true;
            } else {
                // Split: live head, free tail (the tail keeps the
                // guard page that followed the whole run; the head's
                // guard is the first page of the tail, unmapped
                // because free runs are never mapped).
                st.extents[i] = Extent {
                    start,
                    pages,
                    live: true,
                };
                let tail = Extent {
                    start: start + pages + 1,
                    pages: e.pages - pages - 1,
                    live: false,
                };
                if tail.pages > 0 {
                    if let Some(slot) = st.extents.iter_mut().find(|s| s.start == u64::MAX) {
                        *slot = tail;
                    }
                    // No slot for the tail: its pages are stranded
                    // until reboot. VA is plentiful; correctness is
                    // not affected.
                }
            }
            return Some(start);
        }
    }
    // Bump.
    let start = st.cursor;
    if start + pages + 1 > WINDOW_PAGES {
        return None;
    }
    let slot = st.extents.iter_mut().find(|s| s.start == u64::MAX)?;
    *slot = Extent {
        start,
        pages,
        live: true,
    };
    st.cursor = start + pages + 1;
    Some(start)
}

/// Release the extent at `start`, coalescing with adjacent free runs.
fn release(start: u64) {
    let mut st = STATE.lock();
    let Some(idx) = st.extents.iter().position(|e| e.start == start && e.live) else {
        return;
    };
    st.extents[idx].live = false;
    // Coalesce: merge a free run that begins right after this one's
    // guard page, and one that ends right before it.
    loop {
        let cur = st.extents[idx];
        let after = cur.start + cur.pages + 1;
        let mut merged = false;
        for i in 0..MAX_EXTENTS {
            if i == idx {
                continue;
            }
            let e = st.extents[i];
            if e.start == u64::MAX || e.live {
                continue;
            }
            if e.start == after {
                st.extents[idx].pages += 1 + e.pages;
                st.extents[i] = EMPTY;
                merged = true;
            } else if e.start + e.pages + 1 == cur.start {
                st.extents[idx].start = e.start;
                st.extents[idx].pages += 1 + e.pages;
                st.extents[i] = EMPTY;
                merged = true;
            }
        }
        if !merged {
            break;
        }
    }
}

/// The MTE tag BPF-domain memory carries on aarch64: domain 14 maps
/// to tag 13 (`module_text::domain_tag`, FRAME untagged).
#[cfg(target_arch = "aarch64")]
fn bpf_tag() -> Option<u8> {
    narf_arch::aarch64::mte::supported()
        .then(|| crate::module_text::domain_tag_of(narf_lib::id::DomainId::BPF))
        .flatten()
}

/// Map `frame` at window page `page`, keyed/tagged to the BPF domain.
#[cfg(target_arch = "x86_64")]
unsafe fn map_store_page(page: u64, frame: PhysFrame) -> bool {
    use crate::x86_64::paging::{map_4kb, PtFlags};
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return false;
    };
    // The key is written unconditionally, not gated on PKS being
    // live at map time: PK bits are ignored while CR4.PKS is clear,
    // so the leaf is already correct the moment PKS is enabled and
    // no re-key pass over live map storage is ever needed.
    let flags = PtFlags::PRESENT
        | PtFlags::WRITABLE
        | PtFlags::NO_EXEC
        | PtFlags::pk(narf_lib::id::DomainId::BPF.raw());
    // SAFETY: root is the recorded kernel root whose map-store slot
    // was reserved at boot; the page is fresh VA in that window.
    unsafe {
        map_4kb(
            root,
            VirtAddr::new(MAP_STORE_BASE + page * PAGE),
            frame.start_address(),
            flags,
        )
        .is_ok()
    }
}

#[cfg(target_arch = "aarch64")]
unsafe fn map_store_page(page: u64, frame: PhysFrame) -> bool {
    use crate::aarch64::paging::{map_4kb, PtFlags};
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return false;
    };
    let attr = if bpf_tag().is_some() {
        PtFlags::ATTR_TAGGED
    } else {
        PtFlags::ATTR_NORMAL
    };
    let flags = PtFlags::AP_RW_EL1 | PtFlags::UXN | PtFlags::PXN | attr;
    // SAFETY: as the x86_64 arm.
    unsafe {
        map_4kb(
            root,
            VirtAddr::new(MAP_STORE_BASE + page * PAGE),
            frame.start_address(),
            flags,
        )
        .is_ok()
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
unsafe fn map_store_page(_page: u64, _frame: PhysFrame) -> bool {
    false
}

/// Tag every granule of the mapped extent with the BPF tag (aarch64)
/// and return the pointer the caller should hold.
fn caller_ptr(va: u64, pages: u64) -> *mut u8 {
    #[cfg(target_arch = "aarch64")]
    if let Some(tag) = bpf_tag() {
        let tagged = narf_arch::aarch64::mte::with_tag(va, tag);
        let mut off = 0u64;
        while off < pages * PAGE {
            // SAFETY: inside the extent just mapped Tagged Normal.
            unsafe { narf_arch::aarch64::mte::stg((tagged + off) as *mut u8) };
            off += 16;
        }
        return tagged as *mut u8;
    }
    let _ = pages;
    va as *mut u8
}

/// Canonical (untagged) form of a store pointer, for extent lookup.
#[inline]
#[must_use]
pub fn canonical(ptr: *const u8) -> u64 {
    crate::domain_heap::canonical(ptr as u64)
}

/// Whether `ptr` names map-store window memory.
#[inline]
#[must_use]
pub fn owns(ptr: *const u8) -> bool {
    let a = canonical(ptr);
    (MAP_STORE_BASE..MAP_STORE_BASE + WINDOW_PAGES * PAGE).contains(&a)
}

/// Key the direct-map aliases of `frames` to the BPF domain (x86_64).
/// One batched flush for the whole extent. On failure nothing is
/// recorded and the caller must not publish the extent.
#[cfg(target_arch = "x86_64")]
fn key_aliases(frames: &[PhysFrame]) -> bool {
    // SAFETY: the caller owns every frame exclusively and clears the
    // key before any reuse (see `free`).
    unsafe {
        crate::pageattr::set_pages_protection_key(frames, narf_lib::id::DomainId::BPF.raw()).is_ok()
    }
}

#[cfg(not(target_arch = "x86_64"))]
fn key_aliases(_frames: &[PhysFrame]) -> bool {
    // aarch64: the granule tag is the alias-complete mechanism; there
    // is no per-alias key to write.
    true
}

/// Clear the alias key; `false` means the frame must be leaked, not
/// reused under a key nobody recorded.
#[cfg(target_arch = "x86_64")]
fn clear_aliases(frames: &[PhysFrame]) -> bool {
    // SAFETY: exactly the frames `key_aliases` tagged, still owned.
    unsafe { crate::pageattr::clear_pages_protection_key(frames).is_ok() }
}

#[cfg(not(target_arch = "x86_64"))]
fn clear_aliases(_frames: &[PhysFrame]) -> bool {
    true
}

/// Allocate `bytes` of zeroed BPF-keyed storage, page-aligned.
/// `None` on exhaustion — never a shared-heap fallback.
///
/// The pointer is only dereferenceable inside the BPF domain scope:
/// neutral FRAME state denies the BPF key on PKS hardware, so
/// callers copy through scoped accessors.
#[must_use]
pub fn alloc(bytes: usize) -> Option<*mut u8> {
    let pages = (bytes as u64).div_ceil(PAGE).max(1);
    let start = claim(pages)?;
    let va = MAP_STORE_BASE + start * PAGE;
    // Allocate and zero the frames through the direct map first,
    // while their aliases are still FRAME-keyed.
    let mut frames: alloc::vec::Vec<PhysFrame> = alloc::vec::Vec::new();
    if frames.try_reserve_exact(pages as usize).is_err() {
        release(start);
        return None;
    }
    for _ in 0..pages {
        match crate::frame::alloc_frame() {
            Ok(f) => {
                // SAFETY: fresh frame, exclusively ours, direct-mapped.
                unsafe {
                    core::ptr::write_bytes(f.start_address().kernel_mut_ptr::<u8>(), 0, 4096);
                }
                frames.push(f);
            }
            Err(_) => {
                for f in frames {
                    crate::frame::free_frame(f);
                }
                release(start);
                return None;
            }
        }
    }
    if !key_aliases(&frames) {
        for f in frames {
            crate::frame::free_frame(f);
        }
        release(start);
        return None;
    }
    for (i, f) in frames.iter().enumerate() {
        // SAFETY: fresh VA in the reserved window; frame owned above.
        if !unsafe { map_store_page(start + i as u64, *f) } {
            // Roll back: unmap what landed, clear alias keys, free.
            unmap_extent(start, i as u64);
            if clear_aliases(&frames) {
                for f in frames {
                    crate::frame::free_frame(f);
                }
            }
            release(start);
            return None;
        }
    }
    Some(caller_ptr(va, pages))
}

/// Map caller-owned `frames` into the window, keyed, returning the
/// kernel VA. For storage whose frames are also user-mapped (the
/// ring buffer): the user leaf is a separate mapping and carries no
/// supervisor key; the kernel reaches the bytes only through here.
/// The caller keeps owning the frames and must [`unmap_mapped`]
/// before freeing them. Contents are not zeroed.
#[must_use]
pub fn map_frames(frames: &[PhysFrame]) -> Option<*mut u8> {
    if frames.is_empty() {
        return None;
    }
    let pages = frames.len() as u64;
    let start = claim(pages)?;
    if !key_aliases(frames) {
        release(start);
        return None;
    }
    for (i, f) in frames.iter().enumerate() {
        // SAFETY: fresh VA in the reserved window; caller owns frames.
        if !unsafe { map_store_page(start + i as u64, *f) } {
            unmap_extent(start, i as u64);
            let _ = clear_aliases(frames);
            release(start);
            return None;
        }
    }
    Some(caller_ptr(MAP_STORE_BASE + start * PAGE, pages))
}

fn unmap_extent(start: u64, pages: u64) {
    if pages == 0 {
        return;
    }
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return;
    };
    // SAFETY: the extent's leaves are ours, non-global, and the
    // caller has established nothing can still reach them. Frames
    // are released by the caller, not here.
    unsafe {
        crate::paging::unmap_kernel_pages(
            root,
            VirtAddr::new(MAP_STORE_BASE + start * PAGE),
            pages,
            &mut |_| {},
        );
    }
}

/// The extent start page for a store pointer, if it is the base of a
/// live extent.
fn extent_of(ptr: *const u8) -> Option<(u64, u64)> {
    let a = canonical(ptr);
    if !owns(ptr) || a % PAGE != 0 {
        return None;
    }
    let start = (a - MAP_STORE_BASE) / PAGE;
    let st = STATE.lock();
    st.extents
        .iter()
        .find(|e| e.start == start && e.live)
        .map(|e| (e.start, e.pages))
}

/// Free storage from [`alloc`]. Contents must already be dropped
/// (inside the BPF scope); this unmaps, clears alias keys and
/// returns the frames.
///
/// # Safety
/// `ptr`/`bytes` must be a matched pair from [`alloc`], freed once.
pub unsafe fn free(ptr: *mut u8, bytes: usize) {
    let Some((start, pages)) = extent_of(ptr) else {
        return;
    };
    debug_assert_eq!(pages, (bytes as u64).div_ceil(PAGE).max(1));
    // Recover the frames before unmapping.
    let root = crate::bpf_text::kernel_root_for_mapping();
    let mut frames: alloc::vec::Vec<PhysFrame> = alloc::vec::Vec::new();
    if let Some(root) = root {
        for i in 0..pages {
            let va = MAP_STORE_BASE + (start + i) * PAGE;
            // SAFETY: read-only walk of the live kernel root.
            if let Some(phys) = unsafe { crate::paging::translate(root, VirtAddr::new(va)) } {
                frames.push(PhysFrame::containing(phys));
            }
        }
    }
    unmap_extent(start, pages);
    if clear_aliases(&frames) {
        for f in frames {
            crate::frame::free_frame(f);
        }
    }
    // else: leak the frames — never reuse a frame whose direct-map
    // alias still carries the BPF key.
    release(start);
}

/// Unmap frames mapped by [`map_frames`], clearing alias keys. The
/// caller frees the frames afterwards (only if this returns true;
/// on false the alias key could not be cleared and the frames must
/// be leaked).
///
/// # Safety
/// `ptr` must be the base returned by [`map_frames`] for `frames`,
/// unmapped once, with no live kernel pointer into the extent.
pub unsafe fn unmap_mapped(ptr: *mut u8, frames: &[PhysFrame]) -> bool {
    let Some((start, pages)) = extent_of(ptr) else {
        return false;
    };
    debug_assert_eq!(pages, frames.len() as u64);
    unmap_extent(start, pages);
    let cleared = clear_aliases(frames);
    release(start);
    cleared
}

/// Live extents and mapped pages, for diagnostics and smokes.
#[must_use]
pub fn stats() -> (usize, u64) {
    let st = STATE.lock();
    let live = st.extents.iter().filter(|e| e.live).count();
    let pages = st.extents.iter().filter(|e| e.live).map(|e| e.pages).sum();
    (live, pages)
}

// ── In-kernel smokes ───────────────────────────────────────────────────

use narf_kernel_test::{kernel_test_in, TestResult};

/// The store window is keyed, alias-complete, and reusable: allocate,
/// check the window leaf and the direct-map alias both carry the BPF
/// key (x86_64/PKS), write/read through the extent, free, and
/// allocate again into the released run.
fn smoke_bpf_map_store_keyed_and_reused() -> TestResult {
    let Some(p) = alloc(8192) else {
        return TestResult::Fail("map store alloc failed");
    };
    if !owns(p) {
        return TestResult::Fail("map store pointer outside its window");
    }
    #[cfg(target_arch = "x86_64")]
    if narf_arch::x86_64::pks::is_active() {
        let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
            return TestResult::Fail("kernel root disappeared");
        };
        // SAFETY: read-only leaf walk of the live root.
        let flags = unsafe { crate::x86_64::paging::flags_at(root, VirtAddr::new(canonical(p))) };
        match flags {
            Some(f) if f.pk_of() == narf_lib::id::DomainId::BPF.raw() => {}
            _ => return TestResult::Fail("map store leaf is not BPF-keyed"),
        }
        // Alias-complete: the backing frame is recorded keyed.
        // SAFETY: read-only walk.
        let phys = unsafe { crate::paging::translate(root, VirtAddr::new(canonical(p))) };
        match phys.and_then(crate::pageattr::protection_key_of_page) {
            Some(k) if k == narf_lib::id::DomainId::BPF.raw() => {}
            _ => return TestResult::Fail("map store direct-map alias is not BPF-keyed"),
        }
    }
    // Touch the extent inside the BPF scope — the only scope that
    // may. Neutral FRAME state denies the BPF key on PKS hardware.
    {
        let _scope = crate::bpf_scope::enter();
        // SAFETY: 8192 bytes just allocated, BPF scope open.
        unsafe {
            core::ptr::write_volatile(p as *mut u64, 0xB9F5_7001);
            core::ptr::write_volatile(p.add(8184) as *mut u64, 0xB9F5_7002);
            if core::ptr::read_volatile(p as *const u64) != 0xB9F5_7001
                || core::ptr::read_volatile(p.add(8184) as *const u64) != 0xB9F5_7002
            {
                return TestResult::Fail("map store extent did not hold its writes");
            }
        }
    }
    // SAFETY: matched pair.
    unsafe { free(p, 8192) };
    let Some(q) = alloc(4096) else {
        return TestResult::Fail("map store realloc after free failed");
    };
    // SAFETY: matched pair.
    unsafe { free(q, 4096) };
    TestResult::Pass
}
kernel_test_in!("memory", smoke_bpf_map_store_keyed_and_reused);

/// The guard page after an extent is unmapped.
fn smoke_bpf_map_store_guard_unmapped() -> TestResult {
    let Some(p) = alloc(4096) else {
        return TestResult::Fail("map store alloc failed");
    };
    let Some(root) = crate::bpf_text::kernel_root_for_mapping() else {
        return TestResult::Fail("kernel root disappeared");
    };
    // SAFETY: read-only walk.
    let guard = unsafe { crate::paging::translate(root, VirtAddr::new(canonical(p) + PAGE)) };
    // SAFETY: matched pair.
    unsafe { free(p, 4096) };
    if guard.is_some() {
        return TestResult::Fail("map store guard page is mapped");
    }
    TestResult::Pass
}
kernel_test_in!("memory", smoke_bpf_map_store_guard_unmapped);
