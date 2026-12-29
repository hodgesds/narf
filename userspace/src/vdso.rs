// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! vDSO mapping + vvar publication.
//!
//! The kernel builds one shared copy of the `linux-vdso.so.1` image (from
//! `narf_verification::NARF_VDSO_ELF`) plus a single read-only "vvar" page,
//! and maps both into every user process. Layout in each address space:
//!
//! ```text
//!   VDSO_MAP_BASE        ┌──────────────┐  vvar  (RO, SHARED)
//!                        │ seq / cpns /  │
//!                        │ wall_offset   │
//!   VDSO_MAP_BASE+0x1000 ├──────────────┤  vdso ELF (RX, SHARED)  ← AT_SYSINFO_EHDR
//!                        │ linux-vdso.so │
//!                        └──────────────┘
//! ```
//!
//! The vDSO's `__ehdr_start - 4096` reference lands on the vvar page, so its
//! `clock_gettime` fast path reads `cycles_per_ns` + `wall_offset` straight
//! from there. The kernel publishes those under a seqlock so a concurrent
//! `clock_settime` update is observed atomically.
//!
//! In a process in a time namespace, a page of the namespace's own takes the
//! vvar page's place, and the vvar page goes one page below it
//! ([`join_time_ns`]), as Linux orders its TIMENS and VVAR pages:
//!
//! ```text
//!   VDSO_MAP_BASE-0x1000 ┌──────────────┐  vvar  (RO, SHARED)
//!   VDSO_MAP_BASE        ├──────────────┤  seq = 1, the offsets  (RO)
//!   VDSO_MAP_BASE+0x1000 ├──────────────┤  vdso ELF
//! ```
//!
//! A sequence number that is odd for good sends the fast path to where it
//! looks for the offsets, so that no other process pays for the check.
//!
//! The image frames are allocated once and mapped `SHARED`, so they are
//! neither double-freed on the second map nor released on process teardown.

use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
#[cfg(feature = "container")]
use narf_memory::AddressSpaceError;
use narf_memory::{alloc_frame, AddressSpace, PhysAddr, Region, RegionPerms, VirtAddr};

/// Base of the [vvar][vdso] mapping in every process. Chosen well clear of
/// the program (0x0000_0080_…), the brk arena (`[BRK_DEFAULT_BASE = 0x1000_…,
/// BRK_ARENA_TOP = 0x4000_…)`), the interpreter (0x0000_4000_…), the anonymous
/// mmap window (`[0x4080…, 0x7F00…)`), right above which it is, and the stack, which
/// ends at 0x7FFF_FFFE_0000 or up to 16 GiB below and grows down from there. An old
/// vdso base of 0x5000_0000_0000 collided with the (then) brk arena exactly:
/// glibc's `sbrk` grow at the default break failed `map_region` with `Overlap`
/// whenever the vdso was registered. A time namespace has one more page before it
/// (`TIMENS_VVAR_VADDR`).
pub const VDSO_MAP_BASE: u64 = AddressSpace::MMAP_WINDOW_TOP + 0x1000;
const VVAR_VADDR: u64 = VDSO_MAP_BASE;
/// The vDSO ELF base — the value placed in `AT_SYSINFO_EHDR`.
pub const VDSO_VADDR: u64 = VDSO_MAP_BASE + 0x1000;

/// Perms for the vDSO code region (see `map_into`). WRITE|COW are load-bearing,
/// not decorative: `AddressSpace::cow_split_on_write` only recovers a present-RO
/// write fault — which is how glibc's ld.so patches the vDSO dynamic section in
/// place — when the region carries BOTH WRITE (logical write authority) and COW
/// (sharing exists). Dropping them (the pre-mmap-scalability `READ|EXEC`
/// mapping) makes the first vDSO write a fatal #PF that kills systemd PID 1 at
/// boot. Built from raw bits so it stays `const`.
pub(crate) const VDSO_CODE_PERMS: RegionPerms = RegionPerms(
    RegionPerms::READ.0
        | RegionPerms::WRITE.0
        | RegionPerms::EXEC.0
        | RegionPerms::COW.0
        | RegionPerms::LOCK_EXEMPT.0,
);

/// The vvar page's: every process has the same frame, so none may write to it.
/// Linux's `[vvar]` has VM_READ and VM_MAYREAD only.
const VVAR_PERMS: RegionPerms = RegionPerms(
    RegionPerms::READ.0
        | RegionPerms::SHARED.0
        | RegionPerms::LOCK_EXEMPT.0
        | RegionPerms::NO_MAY_WRITE.0
        | RegionPerms::NO_MAY_EXEC.0,
);

// vvar field byte offsets (must match `struct vvar` in data/vdso/vdso.c).
const VVAR_SEQ: usize = 0; // u32
const VVAR_CPNS: usize = 4; // u32
const VVAR_OFF: usize = 8; // i64
const VVAR_MULT: usize = 16; // u32 — steered cycles→ns multiplier (`tkr_mono.mult`)
const VVAR_SHIFT: usize = 20; // u32 — cycles→ns shift
const VVAR_SUSPENDED: usize = 24; // u64 — counter cycles spent suspended
const VVAR_BOOT_OFF: usize = 32; // u64 — offs_boot: BOOTTIME − MONOTONIC (ns)
const VVAR_CYCLE_LAST: usize = 40; // u64 — steered timekeeper anchor (`cycle_last`)
const VVAR_BASE_NS: usize = 48; // u64 — steered ns at the anchor (`basetime`)
const VVAR_RAW_MULT: usize = 56; // u32 — the counter's own multiplier (`tkr_raw`)
const VVAR_RAW_SHIFT: usize = 60; // u32 — the counter's own shift
const VVAR_BASE_FRAC: usize = 64; // u64 — sub-ns rest of `base_ns`, 2^-shift ns (`xtime_nsec`)
                                  // Only on a time namespace's page, which has nothing else but `seq`.
#[cfg(feature = "container")]
const VVAR_TIMENS: usize = 72; // u32 — 1: this is such a page (`VDSO_CLOCKMODE_TIMENS`)
#[cfg(feature = "container")]
const VVAR_TIMENS_MONOTONIC: usize = 80; // i64 — ns to add to CLOCK_MONOTONIC and _RAW
#[cfg(feature = "container")]
const VVAR_TIMENS_BOOTTIME: usize = 88; // i64 — ns to add to CLOCK_BOOTTIME

struct VdsoImage {
    vvar_frame: PhysAddr,
    vdso_frames: Vec<PhysAddr>,
}

static VDSO: IrqSafeSpinLock<Option<VdsoImage>> = IrqSafeSpinLock::new(None);

/// Build the shared vDSO + vvar pages from the embedded image. A no-op when
/// the image is empty (the build host lacked clang/lld) — the kernel then
/// advertises no vDSO and libc falls back to syscalls. `cycles_per_ns` seeds
/// the vvar clock scale.
pub fn register_vdso_image(bytes: &[u8], cycles_per_ns: u32) {
    if bytes.is_empty() {
        return;
    }
    let mut g = VDSO.lock();
    if g.is_some() {
        return; // already built
    }
    // vvar page.
    let vvar = match alloc_frame() {
        Ok(f) => f.start_address(),
        Err(_) => return,
    };
    zero_frame(vvar);

    // vdso code pages (raw file image, contiguous; file offset == vaddr).
    let pages = bytes.len().div_ceil(4096);
    let mut frames = Vec::with_capacity(pages);
    for i in 0..pages {
        let frame = match alloc_frame() {
            Ok(f) => f.start_address(),
            Err(_) => return,
        };
        zero_frame(frame);
        let off = i * 4096;
        let chunk = core::cmp::min(4096, bytes.len() - off);
        // SAFETY: freshly-allocated frame, identity-mapped in low RAM; chunk <= 4096.
        unsafe {
            core::ptr::copy_nonoverlapping(
                bytes.as_ptr().add(off),
                frame.kernel_mut_ptr::<u8>(),
                chunk,
            );
        }
        frames.push(frame);
    }

    // Hold a PERMANENT COW reference on every master frame. The vDSO is
    // mapped into each process as a private copy-on-write region backed
    // by these masters (see `map_into`); this baseline ref keeps the
    // master count > 1 so a write-fault always SPLITS (giving the writer
    // a private page) instead of taking cow_split's sole-owner shortcut
    // that would write through to the shared master — and it guarantees
    // the global masters are never freed by a process teardown.
    for &f in &frames {
        let _ = narf_memory::frame::cow::inc_ref(f);
    }

    // Publish the wall-clock offset the kernel already anchored to the CMOS
    // RTC at boot (bare_main), NOT a hard 0 — otherwise the vDSO's
    // CLOCK_REALTIME fast path reports epoch 1970 until some process happens to
    // call clock_settime, even though the syscall path reads real wall time.
    write_vvar(
        vvar,
        cycles_per_ns.max(1),
        narf_scheduler::narf_time::wall_offset_ns(),
    );
    *g = Some(VdsoImage {
        vvar_frame: vvar,
        vdso_frames: frames,
    });
    // Every NTP re-anchor of the steered timekeeper republishes the clock data
    // (`update_vsyscall`), and so does every clock step or resume: the wall
    // offset, the suspend offset and `offs_boot`.
    narf_scheduler::narf_time::steer::set_vsyscall_notifier(republish);
}

/// `update_vsyscall` notifier: republish the current clock data.
fn republish() {
    update_wall_offset(narf_scheduler::narf_time::wall_offset_ns());
}

/// Publish a new realtime offset (called from `clock_settime`). Seqlock-
/// guarded so the vDSO never reads a torn value.
pub fn update_wall_offset(offset_ns: i64) {
    let g = VDSO.lock();
    if let Some(img) = g.as_ref() {
        let cpns = read_u32(img.vvar_frame, VVAR_CPNS);
        write_vvar(img.vvar_frame, cpns.max(1), offset_ns);
    }
}

/// Map the vvar + vdso pages into `addr_space`. Returns the vDSO base vaddr
/// for `AT_SYSINFO_EHDR`, or `None` if no vDSO is registered / mapping fails.
pub fn map_into(addr_space: &AddressSpace) -> Option<u64> {
    let g = VDSO.lock();
    let img = g.as_ref()?;
    addr_space
        .map_region(Region {
            base: VirtAddr::new(VVAR_VADDR),
            len: 0x1000,
            perms: VVAR_PERMS,
            phys: alloc::vec![img.vvar_frame].into(),
        })
        .ok()?;
    // Map the vDSO code+dynamic as a PRIVATE copy-on-write region backed
    // by the shared master frames — NOT MAP_SHARED. glibc's ld.so writes
    // the vDSO's dynamic section in-place (adjusting `d_un` by the load
    // bias); if that were shared, one process's write would corrupt every
    // other's (a later ld.so would double the bias into a non-canonical
    // pointer). As a COW region the write faults, cow_split hands the
    // writer a private page, and the master stays pristine (0-based
    // `d_un`) for the next process. `inc_ref` per mapping keeps the
    // master's refcount > 1 so the split path (not the sole-owner
    // shortcut) is taken; the teardown's `free_frame` dec_refs it back.
    //
    // WRITE|COW are REQUIRED, not decorative: `cow_split_on_write` only
    // recovers a present-RO write fault when the region carries BOTH
    // WRITE (logical write authority) and COW (sharing exists). It's the
    // permanent `inc_ref` above — NOT a WRITE-clear leaf — that keeps the
    // per-process leaf read-only until the write: `user_page_writable`
    // returns false while the master refcount stays > 1, so the vDSO
    // executes read-only and ld.so's store faults into the COW split. The
    // split then hands the writer a refcount-1 private frame whose leaf
    // becomes writable+executable (map_region/materialize do not apply the
    // syscall-level W^X gate). Omitting these flags — as the pre-
    // mmap-scalability `READ|EXEC` mapping did — makes cow_split decline
    // the fault and systemd's first vDSO write take a fatal #PF at boot.
    let vdso_len = (img.vdso_frames.len() as u64) << 12;
    for &f in &img.vdso_frames {
        let _ = narf_memory::frame::cow::inc_ref(f);
    }
    let mapped = addr_space.map_region(Region {
        base: VirtAddr::new(VDSO_VADDR),
        len: vdso_len,
        perms: VDSO_CODE_PERMS,
        phys: img.vdso_frames.clone().into(),
    });
    if mapped.is_err() {
        // No region holds the references that were taken for this one.
        narf_memory::frame::free_phys_batch(&img.vdso_frames);
        return None;
    }
    Some(VDSO_VADDR)
}

/// Where the vvar page is in a process in a time namespace.
#[cfg(feature = "container")]
const TIMENS_VVAR_VADDR: u64 = VDSO_MAP_BASE - 0x1000;

/// How a time namespace's page is mapped: private, so that each mapping holds
/// a reference to it, and COW, so that nobody writes to the page the others
/// read, whatever a debugger does.
///
/// LINUX-GAP: `[vvar]` is VM_PFNMAP. A debugger can read this page here, and
/// change it for its tracee alone.
#[cfg(feature = "container")]
const TIMENS_PERMS: RegionPerms = RegionPerms(
    RegionPerms::READ.0
        | RegionPerms::COW.0
        | RegionPerms::LOCK_EXEMPT.0
        | RegionPerms::NO_MAY_WRITE.0
        | RegionPerms::NO_MAY_EXEC.0,
);

/// Make `page` an unwritten page for a time namespace.
#[cfg(feature = "container")]
pub(crate) fn clear_time_ns_page(page: PhysAddr) {
    zero_frame(page);
}

/// `timens_setup_vdso_data`: the offsets of a time namespace in ns, on its
/// page, which nothing has mapped yet.
#[cfg(feature = "container")]
pub(crate) fn write_time_ns_page(page: PhysAddr, monotonic: i64, boottime: i64) {
    let base = page.kernel_mut_ptr::<u8>();
    // SAFETY: an identity-mapped frame of the namespace's own; all offsets
    // are aligned and within the page.
    unsafe {
        core::ptr::write_volatile(base.add(VVAR_TIMENS_MONOTONIC) as *mut i64, monotonic);
        core::ptr::write_volatile(base.add(VVAR_TIMENS_BOOTTIME) as *mut i64, boottime);
        core::ptr::write_volatile(base.add(VVAR_TIMENS) as *mut u32, 1);
        core::ptr::write_volatile(base.add(VVAR_SEQ) as *mut u32, 1);
    }
    fence(Ordering::Release);
}

/// `vdso_join_timens`: programs that run in `space` read the clocks of the
/// time namespace that `page` belongs to, `None` for the initial one. No task
/// is running in `space` but the caller. Fails for want of memory, or of room
/// below the vvar page.
#[cfg(feature = "container")]
pub(crate) fn join_time_ns(
    space: &AddressSpace,
    page: Option<PhysAddr>,
) -> Result<(), AddressSpaceError> {
    let Some(vvar) = VDSO.lock().as_ref().map(|img| img.vvar_frame) else {
        return Ok(());
    };
    swap_clock_page(space, vvar, page)
}

/// The body of [`join_time_ns`], with the vvar page `vvar`.
#[cfg(feature = "container")]
fn swap_clock_page(
    space: &AddressSpace,
    vvar: PhysAddr,
    page: Option<PhysAddr>,
) -> Result<(), AddressSpaceError> {
    let is_vvar = |at: u64| {
        let at = VirtAddr::new(at);
        space.mapping_at(at).is_some_and(|region| {
            // Its flags can have changed: mprotect(2), and what a tracer
            // does to follow writes.
            region.len == 0x1000 && region.perms.contains(RegionPerms::SHARED)
        }) && space.page_backing(at).is_some_and(|(_, phys)| phys == vvar)
    };
    // The page that a program finds first: the vvar page or a namespace's. An
    // IA-32 program has neither, and any program may have unmapped it.
    //
    // LINUX-GAP: one that mremap(2)ed it elsewhere keeps the clocks it had. In
    // a namespace, mremap(2) of the page is -EFAULT.
    //
    // A program can have changed the namespace's page and its flags. It has no
    // other way to a private mapping with LOCK_EXEMPT and COW.
    let is_timens = space
        .mapping_at(VirtAddr::new(VVAR_VADDR))
        .is_some_and(|region| {
            let special = RegionPerms(RegionPerms::COW.0 | RegionPerms::LOCK_EXEMPT.0);
            region.len == 0x1000
                && region.perms.contains(special)
                && !region.perms.contains(RegionPerms::SHARED)
        });
    if !is_timens && !is_vvar(VVAR_VADDR) {
        return Ok(());
    }
    let place = |at: u64, perms: RegionPerms, frame: PhysAddr| -> Result<(), AddressSpaceError> {
        let region = Region {
            base: VirtAddr::new(at),
            len: 0x1000,
            perms,
            phys: alloc::vec![frame].into(),
        };
        if perms.contains(RegionPerms::SHARED) {
            space.with_vma_transaction(|| {
                narf_memory::with_address_space_shared_mapping_transaction(space.identity(), || {
                    // SAFETY: both transactions are held.
                    unsafe {
                        space.replace_region_locked_limited_receipt(
                            region,
                            false,
                            u64::MAX,
                            true,
                            true,
                        )
                    }
                })
            })?;
        } else {
            space.replace_region_limited(region, false, u64::MAX, true)?;
        }
        // SAFETY: `space` is live, and so are its page tables. A page that is
        // not mapped now is mapped when it is first read.
        let _ = unsafe { space.materialize_range(VirtAddr::new(at), 0x1000) };
        Ok(())
    };
    let Some(page) = page else {
        if is_timens {
            place(VVAR_VADDR, VVAR_PERMS, vvar)?;
        }
        return Ok(());
    };
    if !is_vvar(TIMENS_VVAR_VADDR) {
        // Outside where mmap(2) looks for room, so only MAP_FIXED can have put
        // something there. That stays.
        if space.mapping_at(VirtAddr::new(TIMENS_VVAR_VADDR)).is_some() {
            return Err(AddressSpaceError::Overlap);
        }
        place(TIMENS_VVAR_VADDR, VVAR_PERMS, vvar)?;
    }
    // The mapping's reference, which goes with the mapping.
    let _ = narf_memory::frame::cow::inc_ref(page);
    place(VVAR_VADDR, TIMENS_PERMS, page).inspect_err(|_| {
        narf_memory::free_frame(narf_memory::frame::PhysFrame::new(page));
    })
}

fn zero_frame(frame: PhysAddr) {
    // SAFETY: identity-mapped freshly-allocated frame.
    unsafe {
        core::ptr::write_bytes(frame.kernel_mut_ptr::<u8>(), 0, 4096);
    }
}

fn read_u32(frame: PhysAddr, off: usize) -> u32 {
    // SAFETY: identity-mapped vvar frame; off+4 <= 4096.
    unsafe { core::ptr::read_volatile((frame.kernel_ptr::<u8>()).add(off) as *const u32) }
}

/// Write the vvar fields under a seqlock: bump seq to odd, store the
/// payload, bump to even. Readers retry while seq is odd or changes.
///
/// `update_vsyscall`: the steered timekeeper (`narf_time::steer::params`)
/// the vDSO's CLOCK_MONOTONIC, BOOTTIME and REALTIME are computed from —
/// `ns = base_ns + ((cyc - cycle_last) * mult + base_frac) >> shift`, exactly the
/// kernel's arithmetic — and the counter's own scale for
/// CLOCK_MONOTONIC_RAW (`ns = (cyc * raw_mult) >> raw_shift`, the kernel's
/// `local_clock`). Both come from live state, so a re-publish always
/// reflects the current scale and rate.
fn write_vvar(frame: PhysAddr, cycles_per_ns: u32, offset_ns: i64) {
    let steered = narf_scheduler::narf_time::steer::params();
    let (raw_mult, raw_shift) = narf_scheduler::narf_time::cyc_to_ns_mult_shift();
    let base = frame.kernel_mut_ptr::<u8>();
    // SAFETY: identity-mapped vvar frame; all offsets within the page.
    unsafe {
        let seq_ptr = base.add(VVAR_SEQ) as *mut u32;
        let seq = core::ptr::read_volatile(seq_ptr);
        core::ptr::write_volatile(seq_ptr, seq | 1); // odd: writing
        fence(Ordering::Release);
        core::ptr::write_volatile(base.add(VVAR_CPNS) as *mut u32, cycles_per_ns);
        core::ptr::write_volatile(base.add(VVAR_OFF) as *mut i64, offset_ns);
        core::ptr::write_volatile(base.add(VVAR_MULT) as *mut u32, steered.mult);
        core::ptr::write_volatile(base.add(VVAR_SHIFT) as *mut u32, steered.shift);
        core::ptr::write_volatile(base.add(VVAR_CYCLE_LAST) as *mut u64, steered.cycle_last);
        core::ptr::write_volatile(base.add(VVAR_BASE_NS) as *mut u64, steered.base_ns);
        core::ptr::write_volatile(base.add(VVAR_BASE_FRAC) as *mut u64, steered.base_frac);
        core::ptr::write_volatile(base.add(VVAR_RAW_MULT) as *mut u32, raw_mult);
        core::ptr::write_volatile(base.add(VVAR_RAW_SHIFT) as *mut u32, raw_shift);
        core::ptr::write_volatile(
            base.add(VVAR_SUSPENDED) as *mut u64,
            narf_scheduler::narf_time::suspended_cycles(),
        );
        core::ptr::write_volatile(
            base.add(VVAR_BOOT_OFF) as *mut u64,
            narf_scheduler::narf_time::boot_offset_ns(),
        );
        fence(Ordering::Release);
        core::ptr::write_volatile(seq_ptr, (seq | 1).wrapping_add(1)); // even
    }
}

mod tests {
    use super::*;
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// `update_vsyscall` publishes the steered timekeeper, the clock data the
    /// vDSO's CLOCK_MONOTONIC, BOOTTIME and REALTIME are computed from
    /// (`vdso_clock`'s `cycle_last`, `basetime`, `mult`, `shift`), and the
    /// counter's own scale for CLOCK_MONOTONIC_RAW. `struct vvar` in
    /// `verification/data/vdso/vdso.c`: `mult`/`shift` at 16/20 are the steered
    /// pair, `cycle_last` at 40, `base_ns` at 48, `raw_mult`/`raw_shift` at
    /// 56/60, `base_frac` at 64. While `adjtimex` holds +500 ppm, the published multiplier must be
    /// the steered one, and the vDSO's arithmetic on the page must agree with
    /// the kernel's CLOCK_MONOTONIC and CLOCK_MONOTONIC_RAW.
    ///
    /// The kernel-test boot runs before `bare_main`'s boot-init registers the
    /// vDSO image, so there the page under test is a scratch frame published
    /// by the same writer (`write_vvar`); a boot with a registered image
    /// checks the live page, which the re-anchor itself republished.
    fn smoke_vdso_vvar_publishes_the_steered_clock() -> TestResult {
        use narf_scheduler::narf_time;
        let live = VDSO.lock().as_ref().map(|img| img.vvar_frame);
        let scratch = match live {
            Some(_) => None,
            None => match alloc_frame() {
                Ok(f) => Some(f),
                Err(_) => return TestResult::Fail("no frame for a scratch vvar page"),
            },
        };
        let frame = match (live, scratch) {
            (Some(frame), _) => frame,
            (None, Some(f)) => f.start_address(),
            (None, None) => return TestResult::Fail("no vvar page to check"),
        };
        if scratch.is_some() {
            zero_frame(frame);
        }
        let read_u64 = |off: usize| {
            // SAFETY: identity-mapped vvar frame; off+8 <= 4096.
            unsafe { core::ptr::read_volatile(frame.kernel_ptr::<u8>().add(off) as *const u64) }
        };
        narf_time::ntp::__test_reset();
        let mut tx = narf_time::ntp::Timex {
            modes: narf_time::ntp::ADJ_FREQUENCY,
            freq: 500 << 16,
            ..Default::default()
        };
        let _ = narf_time::ntp::adjtimex(&mut tx, 0, 0);
        if scratch.is_some() {
            write_vvar(
                frame,
                narf_time::cycles_per_ns(),
                narf_time::wall_offset_ns(),
            );
        }
        let verdict = (|| {
            let (raw_mult, raw_shift) = narf_time::cyc_to_ns_mult_shift();
            // One consistent copy of the page, under its seqlock.
            let (mult, shift, cycle_last, base_ns, vraw_mult, vraw_shift, base_frac) = loop {
                let seq = read_u32(frame, VVAR_SEQ);
                if seq & 1 != 0 {
                    continue;
                }
                fence(Ordering::Acquire);
                let page = (
                    read_u32(frame, VVAR_MULT),
                    read_u32(frame, VVAR_SHIFT),
                    read_u64(VVAR_CYCLE_LAST),
                    read_u64(VVAR_BASE_NS),
                    read_u32(frame, VVAR_RAW_MULT),
                    read_u32(frame, VVAR_RAW_SHIFT),
                    read_u64(VVAR_BASE_FRAC),
                );
                fence(Ordering::Acquire);
                if read_u32(frame, VVAR_SEQ) == seq {
                    break page;
                }
            };
            let want = u64::from(raw_mult) + u64::from(raw_mult) / 2000;
            if u64::from(mult).abs_diff(want) > 2 {
                // Discriminator for #2654: report the published mult
                // against the steered one, so the next failure tells a
                // never-steered page (mult == raw) from a wrong-scale one.
                let msg = alloc::format!(
                    "the vvar multiplier is not the +500 ppm steered one (page mult {}, want {})",
                    mult,
                    want
                );
                let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
                return Err(s);
            }
            if vraw_mult != raw_mult || vraw_shift != raw_shift {
                return Err("the vvar raw scale is not the counter's");
            }
            // Bracket the counter reads: under TCG one counter read costs
            // ~10 us of virtual time, so a vdso value computed from one
            // cycle sample cannot be compared against a kernel value read
            // at another instant within a 2 us tolerance. Sample cyc0,
            // then the kernel clocks, then cyc1, and require the kernel
            // value to lie in the vdso interval [vdso(cyc0), vdso(cyc1)]
            // +/- 2000 ns. The mult check (+/-2) above stays the primary
            // guard for a wrong or stale multiplier.
            let (mono, raw, cyc0, cyc1) = narf_lib::sync::without_interrupts(|| {
                let cyc0 = narf_time::now_cycles();
                let mono = narf_time::monotonic_ns();
                let raw = narf_time::local_clock();
                let cyc1 = narf_time::now_cycles();
                (mono, raw, cyc0, cyc1)
            });
            let vdso_at = |cyc: u64| -> (u64, u64) {
                let since = u128::from(cyc.saturating_sub(cycle_last));
                (
                    base_ns + ((since * u128::from(mult) + u128::from(base_frac)) >> shift) as u64,
                    ((u128::from(cyc) * u128::from(vraw_mult)) >> vraw_shift) as u64,
                )
            };
            let (vdso_mono_lo, vdso_raw_lo) = vdso_at(cyc0);
            let (vdso_mono_hi, vdso_raw_hi) = vdso_at(cyc1);
            if mono < vdso_mono_lo.saturating_sub(2_000) || mono > vdso_mono_hi + 2_000 {
                // Discriminator for #2654: the mult check above passed,
                // so the page carries the steered multiplier — the
                // disagreement must come from the anchor. Report the
                // interval plus the page anchor against the live steer
                // params, so the next failure pins a stale page vs a
                // live-anchor move between the two reads.
                let live = narf_time::steer::params();
                let msg = alloc::format!(
                    "the vDSO's CLOCK_MONOTONIC disagrees with the kernel's (kernel {} ns, vdso [{}..{}] ns; page mult {} shift {} cycle_last {} base_ns {}; live mult {} shift {} cycle_last {} base_ns {} rate {})",
                    mono,
                    vdso_mono_lo,
                    vdso_mono_hi,
                    mult,
                    shift,
                    cycle_last,
                    base_ns,
                    live.mult,
                    live.shift,
                    live.cycle_last,
                    live.base_ns,
                    narf_time::steer::rate()
                );
                let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
                return Err(s);
            }
            if raw < vdso_raw_lo.saturating_sub(2_000) || raw > vdso_raw_hi + 2_000 {
                let msg = alloc::format!(
                    "the vDSO's CLOCK_MONOTONIC_RAW disagrees with the kernel's (kernel {} ns, vdso [{}..{}] ns)",
                    raw,
                    vdso_raw_lo,
                    vdso_raw_hi
                );
                let s: &'static str = alloc::boxed::Box::leak(msg.into_boxed_str());
                return Err(s);
            }
            Ok(())
        })();
        narf_time::ntp::__test_reset();
        if let Some(f) = scratch {
            narf_memory::free_frame(f);
        }
        match verdict {
            Ok(()) => TestResult::Pass,
            Err(why) => TestResult::Fail(why),
        }
    }
    kernel_test_in!("vdso/steer", smoke_vdso_vvar_publishes_the_steered_clock);

    /// The first page's frame and permissions at `at` in `space`.
    #[cfg(feature = "container")]
    fn mapped(space: &AddressSpace, at: u64) -> Option<(PhysAddr, RegionPerms)> {
        let region = space.lookup(VirtAddr::new(at))?;
        Some((region.backing_at(0), region.perms))
    }

    /// `vdso_join_timens`: a namespace's page takes the vvar page's place, and
    /// the vvar page is then the one below. A fork copies that, a second join
    /// changes the namespace's page alone, and the way back leaves the vvar
    /// page where every other program finds it. Each mapping holds a reference.
    #[cfg(feature = "container")]
    fn smoke_vdso_join_time_ns_swaps_the_clock_page() -> TestResult {
        use narf_memory::frame::cow;
        let frames: Vec<_> = (0..3).filter_map(|_| alloc_frame().ok()).collect();
        let [vvar, one, two] = frames[..] else {
            return TestResult::Fail("no frames");
        };
        let [vvar, one, two] = [vvar, one, two].map(|frame| frame.start_address());
        for page in [vvar, one, two] {
            zero_frame(page);
        }
        write_time_ns_page(one, -5, 7);
        let run = || -> Result<(), &'static str> {
            // SAFETY: paging is live in a kernel test.
            let space = unsafe { AddressSpace::new_for_user() }.map_err(|_| "no address space")?;
            // An IA-32 program has no vvar page, and gets none.
            swap_clock_page(&space, vvar, Some(one)).map_err(|_| "join without a vDSO failed")?;
            if mapped(&space, VVAR_VADDR).is_some() || mapped(&space, TIMENS_VVAR_VADDR).is_some() {
                return Err("a program without a vDSO got a clock page");
            }
            space
                .map_region(Region {
                    base: VirtAddr::new(VVAR_VADDR),
                    len: 0x1000,
                    perms: VVAR_PERMS,
                    phys: alloc::vec![vvar].into(),
                })
                .map_err(|_| "the vvar page cannot be mapped")?;
            let has = |space: &AddressSpace, page: PhysAddr| {
                mapped(space, VVAR_VADDR) == Some((page, TIMENS_PERMS))
                    && mapped(space, TIMENS_VVAR_VADDR) == Some((vvar, VVAR_PERMS))
            };
            // A program may change the access to either page.
            let protect = |space: &AddressSpace, at: u64, perms: RegionPerms| {
                space
                    .mprotect_range(VirtAddr::new(at), 0x1000, perms)
                    .map_err(|_| "mprotect failed")
            };
            protect(&space, VVAR_VADDR, RegionPerms(0))?;
            swap_clock_page(&space, vvar, Some(one)).map_err(|_| "join failed")?;
            if !has(&space, one) || cow::count(one) != 2 {
                return Err("the namespace's page is not where the vDSO looks");
            }
            // SAFETY: as above.
            let child = unsafe { space.clone_for_fork() }.map_err(|_| "fork failed")?;
            if !has(&child, one) || cow::count(one) != 3 {
                return Err("a fork does not keep the clock page");
            }
            protect(&child, VVAR_VADDR, RegionPerms(0))?;
            protect(&child, TIMENS_VVAR_VADDR, RegionPerms(0))?;
            swap_clock_page(&child, vvar, Some(two)).map_err(|_| "a second join failed")?;
            protect(&child, TIMENS_VVAR_VADDR, RegionPerms::READ)?;
            if !has(&child, two) || !has(&space, one) {
                return Err("a join changed the wrong page");
            }
            swap_clock_page(&space, vvar, None).map_err(|_| "the way back failed")?;
            if mapped(&space, VVAR_VADDR) != Some((vvar, VVAR_PERMS)) {
                return Err("the vvar page is not back");
            }
            Ok(())
        };
        let verdict = run();
        // SAFETY: identity-mapped frames of this test's; aligned and in bounds.
        let intact = unsafe {
            let page = one.kernel_ptr::<u8>();
            core::ptr::read_volatile(page as *const u32) == 1
                && core::ptr::read_volatile(page.add(VVAR_TIMENS) as *const u32) == 1
                && core::ptr::read_volatile(page.add(VVAR_TIMENS_MONOTONIC) as *const i64) == -5
                && core::ptr::read_volatile(page.add(VVAR_TIMENS_BOOTTIME) as *const i64) == 7
        };
        for frame in frames {
            narf_memory::free_frame(frame);
        }
        match verdict {
            Ok(()) if intact => TestResult::Pass,
            Ok(()) => TestResult::Fail("the namespace's page was written to or freed"),
            Err(why) => TestResult::Fail(why),
        }
    }
    #[cfg(feature = "container")]
    kernel_test_in!("vdso/timens", smoke_vdso_join_time_ns_swaps_the_clock_page);

    /// `mprotect_fixup`'s VM_MAYWRITE and VM_MAYEXEC test: no program can make
    /// the page that all of them read the time from writable, not by way of a
    /// larger range, another address or a child either. Nor does the exit of a
    /// thread whose child-tid word is said to be there, or outside user memory:
    /// `mm_release` clears it with `put_user`.
    fn smoke_vdso_vvar_stays_read_only() -> TestResult {
        use crate::abi_test_support::{a0, a2, a4, call, install_test_address_space, with_setup};
        use crate::errno::wire::EACCES;
        use crate::syscall::Syscall;
        use narf_memory::{RemoteAccess, RemoteBuf};
        const PROT_NONE: u64 = 0;
        const PROT_READ: u64 = 1;
        const PROT_WRITE: u64 = 2;
        const PROT_EXEC: u64 = 4;
        const MREMAP_MAYMOVE_FIXED: u64 = 3;
        const ELSEWHERE: u64 = AddressSpace::USER_FIXED_FLOOR + 0x40_0000;
        let Ok(vvar) = alloc_frame() else {
            return TestResult::Fail("no frame for a scratch vvar page");
        };
        zero_frame(vvar.start_address());
        let map = |space: &AddressSpace, at: u64, perms, phys: Vec<PhysAddr>| {
            let region = Region {
                base: VirtAddr::new(at),
                len: 0x1000,
                perms,
                phys: phys.into(),
            };
            space.map_region(region).map_err(|_| "map_region failed")
        };
        let protect = |at: u64, len: u64, prot| call(Syscall::MProtect.raw(), a2(at, len, prot));
        let verdict = with_setup(|| {
            install_test_address_space()?;
            let space = crate::handlers::current_address_space().ok_or("no address space")?;
            map(
                &space,
                VVAR_VADDR,
                VVAR_PERMS,
                alloc::vec![vvar.start_address()],
            )?;
            // An ordinary mapping of the program's, right below.
            let private = RegionPerms::READ | RegionPerms::WRITE;
            map(
                &space,
                VVAR_VADDR - 0x1000,
                private,
                alloc::vec![PhysAddr::new(0)],
            )?;
            // SAFETY: `space` is a live user address space.
            unsafe { space.materialize() }.map_err(|_| "materialize failed")?;
            let exit_with = |word: u64| {
                let _ = call(Syscall::SetTidAddress.raw(), a0(word));
                let me = crate::handlers::current_task_id();
                crate::handlers::fire_clear_child_tid_on_exit(me, me);
            };
            let mut own = 0xa5a5_a5a5_u32;
            let own = &raw mut own;
            exit_with(own as u64);
            // SAFETY: a local variable.
            if unsafe { own.read_volatile() } != 0xa5a5_a5a5 {
                return Err("a thread's exit wrote outside user memory");
            }
            for (word, cleared) in [(VVAR_VADDR + 16, false), (VVAR_VADDR - 0x1000, true)] {
                let mut now = [0xa5; 4];
                let access = RemoteAccess {
                    write: true,
                    force: false,
                    expand_stack: None,
                };
                if cleared {
                    // SAFETY: as above.
                    unsafe { space.access_remote(word, RemoteBuf::Write(&now), access) };
                } else {
                    // SAFETY: this test's own frame, in the direct map.
                    unsafe { *vvar.start_address().kernel_mut_ptr::<[u8; 32]>() = [0xa5; 32] };
                }
                exit_with(word);
                if cleared {
                    let read = RemoteAccess {
                        write: false,
                        ..access
                    };
                    // SAFETY: as above.
                    unsafe { space.access_remote(word, RemoteBuf::Read(&mut now), read) };
                } else {
                    // SAFETY: as above.
                    let page = unsafe { *vvar.start_address().kernel_ptr::<[u8; 32]>() };
                    now.copy_from_slice(&page[16..20]);
                }
                if now != [if cleared { 0 } else { 0xa5 }; 4] {
                    return Err("a thread's exit does not go by what it may write");
                }
            }
            for prot in [PROT_WRITE, PROT_READ | PROT_WRITE, PROT_READ | PROT_EXEC] {
                if protect(VVAR_VADDR, 0x1000, prot) != Some(EACCES)
                    || protect(VVAR_VADDR - 0x1000, 0x2000, prot) != Some(EACCES)
                {
                    return Err("the vvar page was made writable or executable");
                }
            }
            if protect(VVAR_VADDR, 0x1000, PROT_NONE) != Some(0)
                || protect(VVAR_VADDR, 0x1000, PROT_READ) != Some(0)
            {
                return Err("a program may take the vvar page away from itself");
            }
            // SAFETY: paging is live in a kernel test.
            let child = unsafe { space.clone_for_fork() }.map_err(|_| "fork failed")?;
            if child.lookup(VirtAddr::new(VVAR_VADDR)).map(|r| r.perms) != Some(VVAR_PERMS) {
                return Err("a child's vvar page has other permissions");
            }
            let args = a4(VVAR_VADDR, 0x1000, 0x1000, MREMAP_MAYMOVE_FIXED, ELSEWHERE);
            if call(Syscall::Mremap.raw(), args) != Some(ELSEWHERE as i64)
                || protect(ELSEWHERE, 0x1000, PROT_READ | PROT_WRITE) != Some(EACCES)
            {
                return Err("a moved vvar page was made writable");
            }
            Ok(())
        });
        narf_memory::free_frame(vvar);
        verdict
    }
    kernel_test_in!("vdso/protection", smoke_vdso_vvar_stays_read_only);
}
