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
//! The image frames are allocated once and mapped `SHARED`, so they are
//! neither double-freed on the second map nor released on process teardown.

use alloc::vec::Vec;
use core::sync::atomic::{fence, Ordering};

use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::{alloc_frame, AddressSpace, PhysAddr, Region, RegionPerms, VirtAddr};

/// Base of the [vvar][vdso] mapping in every process. Chosen well clear of
/// the program (0x0000_0080_…), the brk arena (`[BRK_DEFAULT_BASE = 0x1000_…,
/// BRK_ARENA_TOP = 0x4000_…)`), the interpreter (0x0000_4000_…), the anonymous
/// mmap window (`[0x4080…, 0x7F00…)`) and the stack region (0x7FFF_FF…). An old
/// vdso base of 0x5000_0000_0000 collided with the (then) brk arena exactly:
/// glibc's `sbrk` grow at the default break failed `map_region` with `Overlap`
/// whenever the vdso was registered. Linux likewise parks the vdso just below
/// the stack.
pub const VDSO_MAP_BASE: u64 = 0x0000_7FFF_0000_0000;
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
    // Every clock step or resume (`clock_was_set`) republishes the clock
    // data: the wall offset, the suspend offset and `offs_boot`; every NTP
    // re-anchor of the steered timekeeper does too (`update_vsyscall`).
    narf_scheduler::narf_time::hrtimer::set_clock_was_set_notifier(republish);
    narf_scheduler::narf_time::steer::set_vsyscall_notifier(republish);
}

/// `clock_was_set` notifier: republish the current clock data.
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
            perms: RegionPerms::READ | RegionPerms::SHARED | RegionPerms::LOCK_EXEMPT,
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
    addr_space
        .map_region(Region {
            base: VirtAddr::new(VDSO_VADDR),
            len: vdso_len,
            perms: VDSO_CODE_PERMS,
            phys: img.vdso_frames.clone().into(),
        })
        .ok()?;
    Some(VDSO_VADDR)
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
/// `monotonic_ns`). Both come from live state, so a re-publish always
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
                let mono = narf_time::steer::monotonic_ns();
                let raw = narf_time::monotonic_ns();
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
}
