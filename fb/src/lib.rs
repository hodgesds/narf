// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! narf-fb — framebuffer scanout abstraction.
//!
//! Sits between the kernel-level display drivers (bochs-display,
//! virtio-gpu) and any consumer that wants to push pixels: the
//! Narf-Ring draw protocol in commit B, the userspace testbin in
//! commit C, future Wayland-shaped compositors.
//!
//! Surface:
//!
//!   * `FbScanout` — trait every backend implements. Exposes
//!     dimensions, format, and a `flush(rect)` hook (no-op for
//!     bochs; TRANSFER+FLUSH on virtio-gpu).
//!   * `select_active() -> Option<&'static dyn FbScanout>` — the
//!     scanout-picker. Prefers bochs (lowest latency, no command
//!     queue) when its BAR is reachable; falls back to virtio-gpu.
//!   * `FbWriter` — bounds-checking Fill/Blit/Flush primitives.
//!     Carries the active scanout reference; its constructor takes
//!     a `Cap<FbScanout, Write>` so unauthorised callers cannot
//!     instantiate one.
//!
//! Cap typing — `FbScanoutCap`:
//!     `Cap<FbScanoutCap, Read>`  — query dimensions only
//!     `Cap<FbScanoutCap, Write>` — full draw access
//!
//! No syscalls live here. The `bootstrap_authority` mints the
//! initial Write cap; subsequent producers narrow rights via the
//! capability lattice.

#![no_std]
#![forbid(unsafe_op_in_unsafe_fn)]
#![deny(missing_debug_implementations)]

extern crate alloc;

pub mod client;
pub mod cmd_ring;
mod creator;
pub mod cursor;
pub mod drain_task;
pub mod fbdev;
pub mod gop;
pub mod registry;
pub mod status;
pub mod vbe;
pub mod vt_cursor;

mod tests;
pub use client::{allocate_singleton_ring, FbClient};
pub use cmd_ring::{DrawCmd, DrawRing, RING_DEPTH, TAG_BLIT, TAG_FILL, TAG_FLUSH};
pub use drain_task::{drain_once, stats as drain_stats, DrainTask};

#[cfg(feature = "amdgpu")]
mod amdgpu_boot;

/// Firmware training or Intel direct KMS temporarily owns display access.
fn drawing_paused() -> bool {
    #[cfg(feature = "amdgpu")]
    let amd = amdgpu_boot::paused();
    #[cfg(not(feature = "amdgpu"))]
    let amd = false;
    #[cfg(feature = "intel")]
    let intel = narf_drivers_gpu::intel_gpu::kms_console_paused();
    #[cfg(not(feature = "intel"))]
    let intel = false;
    amd || intel
}
pub use registry::{
    connect as registry_connect, disconnect as registry_disconnect,
    disconnect_all_for_pid as registry_disconnect_all_for_pid, ConnectError,
};

use core::sync::atomic::{AtomicUsize, Ordering};

use narf_capabilities::{Cap, CapKind, CapType, Read, Write};
use narf_drivers_gpu::scanout_access;
use narf_graphics::{Framebuffer, Pixel32};

/// Pixel format the kernel exposes to consumers. Today we only
/// vend XRGB8888 — both bochs and virtio-gpu's chosen mode use it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum PixelFormat {
    XRGB8888,
}

/// Backend-agnostic scanout view. Implementations are zero-cost
/// wrappers over the underlying driver's framebuffer view.
pub trait FbScanout: Send + Sync + core::fmt::Debug {
    fn width(&self) -> u32;
    fn height(&self) -> u32;
    fn stride(&self) -> u32;
    fn format(&self) -> PixelFormat;
    /// Identifier — "bochs", "virtio-gpu". Used by the picker log
    /// and by tests that want to assert which backend won.
    fn name(&self) -> &'static str;
    /// Push a rectangle from the scanout buffer to the host display.
    /// No-op for direct-FB backends (bochs); on virtio-gpu it issues
    /// TRANSFER_TO_HOST_2D + RESOURCE_FLUSH.
    fn flush(&self, x: u32, y: u32, w: u32, h: u32);
    /// Physical base address of the scanout pixel buffer, if it is a
    /// plain physically-contiguous buffer that can be safely aliased
    /// into a userspace `mmap` (the Linux `/dev/fb0` model). Returns
    /// `None` for backends whose scanout is not directly mappable that
    /// way (e.g. a rebased/ioremapped generic FB). Used by the fbdev
    /// device node — see [`fbdev_info`].
    fn phys_base(&self) -> Option<u64> {
        None
    }
    /// Borrow a `narf_graphics::Framebuffer` view for direct
    /// per-pixel writes. Caller is responsible for serialisation.
    ///
    /// # Safety
    /// Caller must hold a `Cap<FbScanoutCap, Write>` and ensure no
    /// other writer is in flight. The returned Framebuffer aliases
    /// the scanout buffer; lifetime is tied to the scanout's
    /// lifetime. For a replaceable generic scanout, capture and use the view
    /// under `scanout_access::snapshot`; a raw view may otherwise be retained
    /// only with independent backing ownership (the permanent boot range).
    unsafe fn framebuffer(&self) -> Framebuffer;
}

// ── bochs-display backend ───────────────────────────────────────────

#[derive(Debug)]
struct BochsScanout;

impl FbScanout for BochsScanout {
    fn width(&self) -> u32 {
        narf_graphics_driver::bochs::with_controller(|d| d.width).unwrap_or(0)
    }
    fn height(&self) -> u32 {
        narf_graphics_driver::bochs::with_controller(|d| d.height).unwrap_or(0)
    }
    fn stride(&self) -> u32 {
        self.width()
    }
    fn format(&self) -> PixelFormat {
        PixelFormat::XRGB8888
    }
    fn name(&self) -> &'static str {
        "bochs"
    }
    fn flush(&self, _x: u32, _y: u32, _w: u32, _h: u32) {
        // bochs is direct-MMIO — pixels appear as soon as they're
        // written. No host-side blit needed.
    }
    fn phys_base(&self) -> Option<u64> {
        // BAR0 phys, which is what a `/dev/fb0` mmap wants — this is one of
        // the few places a physical address is the right answer. The
        // `fb_reachable()` gate is a sub-4-GiB policy check, not a claim
        // about the kernel identity map, which no longer maps RAM.
        narf_graphics_driver::bochs::with_controller(|d| {
            if d.fb_reachable() {
                Some(d.fb_phys())
            } else {
                None
            }
        })
        .flatten()
    }
    unsafe fn framebuffer(&self) -> Framebuffer {
        // SAFETY: caller-asserted exclusive write access via the cap.
        // bochs::with_controller's framebuffer() returns a fresh
        // pointer view; we replicate it here so the closure's
        // borrow doesn't escape.
        narf_graphics_driver::bochs::with_controller(|d| {
            // SAFETY: same.
            unsafe { d.framebuffer() }
        })
        .expect("bochs scanout selected without controller")
    }
}

// ── Test backend: in-memory scanout ────────────────────────────────
//
// A heap-backed FbScanout used by smokes that want to exercise the
// drain + writer surface without a real display. Only one
// `TestScanout` lives at a time — the global slot is None until
// `install_test_scanout(width, height)` runs, at which point
// `select_active()` returns it (overriding the bochs / virtio-gpu
// preferences). `clear_test_scanout()` removes it.
//
// Used primarily on aarch64, where neither bochs (x86-only) nor
// virtio-gpu (deferred behind ioremap) probes today.

use alloc::vec::Vec;

#[derive(Debug)]
struct TestScanoutInner {
    width: u32,
    height: u32,
    /// Heap pixel buffer. Aliased through `framebuffer()`'s
    /// raw-pointer view — caller-side write semantics handled by
    /// FbWriter's check_live + the smoke's exclusive scope.
    buf: Vec<u32>,
}

#[derive(Debug)]
pub struct TestScanout(narf_lib::sync::IrqSafeSpinLock<TestScanoutInner>);

impl FbScanout for TestScanout {
    fn width(&self) -> u32 {
        self.0.lock().width
    }
    fn height(&self) -> u32 {
        self.0.lock().height
    }
    fn stride(&self) -> u32 {
        self.width()
    }
    fn format(&self) -> PixelFormat {
        PixelFormat::XRGB8888
    }
    fn name(&self) -> &'static str {
        "test"
    }
    fn phys_base(&self) -> Option<u64> {
        // Heap pixel buffer; on the low-4-GiB identity map (x86_64
        // KERNEL_PHYS_OFFSET == 0) its kernel-virtual pointer doubles
        // as the physical base, so the fbdev smokes can exercise
        // mmap_frames without a real display backend.
        Some(self.0.lock().buf.as_ptr() as u64)
    }
    fn flush(&self, _x: u32, _y: u32, _w: u32, _h: u32) {}
    unsafe fn framebuffer(&self) -> Framebuffer {
        let g = self.0.lock();
        // SAFETY: Vec stays alive for the scanout's lifetime;
        // pointer is 4-byte aligned (Vec<u32>); caller's Cap +
        // FbWriter exclusivity gates concurrent writers.
        // SAFETY: Valid memory or trusted environment
        unsafe { Framebuffer::new(g.buf.as_ptr() as *mut u32, g.width, g.height, g.width) }
    }
}

static TEST_SCANOUT: narf_lib::sync::IrqSafeSpinLock<Option<TestScanout>> =
    narf_lib::sync::IrqSafeSpinLock::new(None);

/// Install a test scanout of the given dimensions. Subsequent
/// `select_active()` calls return it (overriding the
/// bochs / virtio-gpu picker). `clear_test_scanout()` undoes.
///
/// # Safety
/// Test-only. Smokes call this synchronously to set up the
/// surface, then tear it down with `clear_test_scanout` before
/// returning.
pub fn install_test_scanout(width: u32, height: u32) {
    let buf = alloc::vec![0u32; (width * height) as usize];
    *TEST_SCANOUT.lock() = Some(TestScanout(narf_lib::sync::IrqSafeSpinLock::new(
        TestScanoutInner { width, height, buf },
    )));
}

pub fn clear_test_scanout() {
    *TEST_SCANOUT.lock() = None;
}

/// Read a pixel from the test scanout. Used by smokes to verify
/// that drained Fill commands actually wrote the expected pixel.
pub fn test_scanout_pixel(x: u32, y: u32) -> Option<Pixel32> {
    let g = TEST_SCANOUT.lock();
    let s = g.as_ref()?;
    let inner = s.0.lock();
    if x >= inner.width || y >= inner.height {
        return None;
    }
    let p = inner.buf[(y * inner.width + x) as usize];
    Some(Pixel32(p))
}

// ── virtio-gpu backend ──────────────────────────────────────────────

#[derive(Debug)]
struct VirtioGpuScanout;

impl FbScanout for VirtioGpuScanout {
    fn width(&self) -> u32 {
        narf_drivers_virtio::gpu_pci::with_controller(|d| d.mode().width).unwrap_or(0)
    }
    fn height(&self) -> u32 {
        narf_drivers_virtio::gpu_pci::with_controller(|d| d.mode().height).unwrap_or(0)
    }
    fn stride(&self) -> u32 {
        self.width()
    }
    fn format(&self) -> PixelFormat {
        PixelFormat::XRGB8888
    }
    fn name(&self) -> &'static str {
        "virtio-gpu"
    }
    fn phys_base(&self) -> Option<u64> {
        narf_drivers_virtio::gpu_pci::with_controller(|d| d.scanout_phys())
    }
    fn flush(&self, _x: u32, _y: u32, _w: u32, _h: u32) {
        // M0: flush always covers the full scanout. Per-rect flush
        // is a future TRANSFER_TO_HOST_2D + RESOURCE_FLUSH dance.
        //
        // `probed_device` + the device's own request gate keep
        // interrupts enabled while the TRANSFER + FLUSH round-trips
        // are polled — holding the global controller lock here masked
        // interrupts for the whole transfer on every flush.
        if let Some(d) = narf_drivers_virtio::gpu_pci::probed_device() {
            // The DRM ioctls use the same queue, in the graphics domain.
            let _scope = narf_scheduler::domain_scope::NestedDomainScope::enter(
                narf_lib::id::DomainId::DRIVER_2,
            );
            let _ = d.flush();
        }
    }
    unsafe fn framebuffer(&self) -> Framebuffer {
        narf_drivers_virtio::gpu_pci::with_controller(|d| {
            // SAFETY: caller holds Write cap.
            unsafe { d.framebuffer() }
        })
        .expect("virtio-gpu scanout selected without controller")
    }
}

// ── amdgpu backend ──────────────────────────────────────────────────

#[derive(Debug)]
#[cfg(feature = "amdgpu")]
struct AmdgpuScanout;

#[cfg(feature = "amdgpu")]
impl FbScanout for AmdgpuScanout {
    fn width(&self) -> u32 {
        narf_drivers_gpu::amdgpu_platform::mapped_console_scanout().map_or(0, |s| s.width)
    }
    fn height(&self) -> u32 {
        narf_drivers_gpu::amdgpu_platform::mapped_console_scanout().map_or(0, |s| s.height)
    }
    fn stride(&self) -> u32 {
        narf_drivers_gpu::amdgpu_platform::mapped_console_scanout().map_or(0, |s| s.stride())
    }
    fn format(&self) -> PixelFormat {
        PixelFormat::XRGB8888
    }
    fn name(&self) -> &'static str {
        "amdgpu"
    }
    fn flush(&self, _x: u32, _y: u32, _w: u32, _h: u32) {
        // amdgpu is a direct-FB backend (CPU writes to VRAM via
        // the BAR0 MMIO mapping; the DCN scanout DMA's from VRAM
        // straight to the panel). No host-side flush needed —
        // matches the bochs path.
    }
    unsafe fn framebuffer(&self) -> Framebuffer {
        if let Some(mapped) = narf_drivers_gpu::amdgpu_platform::mapped_console_scanout() {
            // SAFETY: the driver's active linear surface fits its permanent BAR
            // mapping; the caller serializes pixel writes.
            unsafe { mapped.framebuffer() }
        } else {
            // A cached writer can outlive a modeset or controller handoff.
            // SAFETY: a zero-sized framebuffer performs no pixel accesses.
            unsafe { Framebuffer::new(core::ptr::NonNull::dangling().as_ptr(), 0, 0, 0) }
        }
    }
}

// ── intel-gpu backend ───────────────────────────────────────────────

#[derive(Debug)]
#[cfg(feature = "intel")]
struct IntelGpuScanout;

#[cfg(feature = "intel")]
impl FbScanout for IntelGpuScanout {
    fn width(&self) -> u32 {
        narf_drivers_gpu::intel_gpu::with_controller(|d| {
            d.current_mode().map(|m| m.width).unwrap_or(0)
        })
        .unwrap_or(0)
    }
    fn height(&self) -> u32 {
        narf_drivers_gpu::intel_gpu::with_controller(|d| {
            d.current_mode().map(|m| m.height).unwrap_or(0)
        })
        .unwrap_or(0)
    }
    fn stride(&self) -> u32 {
        narf_drivers_gpu::intel_gpu::with_controller(|d| {
            d.current_mode().map(|m| m.stride_bytes / 4).unwrap_or(0)
        })
        .unwrap_or(0)
    }
    fn format(&self) -> PixelFormat {
        PixelFormat::XRGB8888
    }
    fn name(&self) -> &'static str {
        "intel-gpu"
    }
    fn flush(&self, _x: u32, _y: u32, _w: u32, _h: u32) {
        // Direct-FB backend. No host-side flush needed.
    }
    unsafe fn framebuffer(&self) -> Framebuffer {
        narf_drivers_gpu::intel_gpu::with_controller(|d| {
            let mode = d.current_mode().expect("intel-gpu scanout without mode");
            // GMADR is mapped in the CPU, we offset it by the active scanout
            // offset. `virt` is the dereferenceable kernel VA for the
            // aperture (an ioremap VA for above-map BARs).
            let base = (d.gmadr.virt + mode.gtt_offset as u64) as *mut u32;
            // SAFETY: `base` points into the CPU-mapped GMADR aperture at the
            // active scanout's `gtt_offset`; the aperture is 4-byte aligned and
            // covers `width*height` pixels at `stride_bytes/4` pixels per row.
            // The caller holds the FbScanout cap that serializes writers.
            // SAFETY: Valid memory or trusted environment
            unsafe { Framebuffer::new(base, mode.width, mode.height, mode.stride_bytes / 4) }
        })
        .expect("intel-gpu scanout selected without controller")
    }
}

// ── active-scanout picker ───────────────────────────────────────────

static BOCHS: BochsScanout = BochsScanout;
static VIRTIO_GPU: VirtioGpuScanout = VirtioGpuScanout;
#[cfg(feature = "amdgpu")]
static AMDGPU: AmdgpuScanout = AmdgpuScanout;
#[cfg(feature = "intel")]
static INTEL_GPU: IntelGpuScanout = IntelGpuScanout;
static GENERIC: GenericScanout = GenericScanout;

/// Global registration for the bootloader-provided linear framebuffer.
static GENERIC_FB: narf_lib::sync::IrqSafeSpinLock<
    Option<narf_graphics_driver::generic::GenericFb>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

/// Bus-physical base recorded when the generic FB was registered.
///
/// Kept separate from `GenericFb::addr` because [`rebase_generic`]
/// overwrites that with a mapped VA, while both the early console install
/// and the Late WC remap need the *physical* address to `ioremap`. Reading
/// it out of the live struct made "read this before rebasing" a caller
/// obligation, which is the kind of ordering rule that quietly breaks.
static GENERIC_PHYS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// The generic FB as first registered, so adopting an external scanout can be
/// undone when that stream goes away. Kept separately from `GENERIC_FB`, which
/// is what the console actually draws to and therefore moves.
static BOOT_GENERIC: narf_lib::sync::IrqSafeSpinLock<
    Option<narf_graphics_driver::generic::GenericFb>,
> = narf_lib::sync::IrqSafeSpinLock::new(None);

static BOOT_ADMISSION: narf_lib::sync::IrqSafeSpinLock<
    narf_graphics::console::BootFramebufferAdmission,
> = narf_lib::sync::IrqSafeSpinLock::new(narf_graphics::console::BootFramebufferAdmission::new());
#[cfg(feature = "intel")]
fn exclude_boot_framebuffer_for_lnl() -> bool {
    let mut admission = BOOT_ADMISSION.lock();
    if admission.is_closed() {
        return true;
    }
    let clear = !drawing_paused() && BOOT_GENERIC.lock().is_none() && select_active().is_none();
    if !clear || !narf_graphics::console::close_boot_framebuffer_console() {
        return false;
    }
    admission.close_if_never(true)
}

pub fn register_generic(fb: narf_graphics_driver::generic::GenericFb) {
    // Same gate as exclusion, held through the entire publication. No future
    // boot framebuffer can race into a driver-FLR or its GT-only lifetime.
    let mut admission = BOOT_ADMISSION.lock();
    if !admission.publish() {
        return;
    }
    #[cfg(feature = "amdgpu")]
    narf_drivers_gpu::amdgpu_platform::record_boot_framebuffer(fb);
    // sysfb: the firmware framebuffer simpledrm publishes as a DRM card when
    // no native display driver registers one.
    narf_drivers_gpu::sysfb::record_boot_framebuffer(fb);
    // A GOP console inside an Intel LMEM BAR stays out of the VRAM pool.
    #[cfg(feature = "intel")]
    narf_drivers_gpu::intel_gpu_vram::record_boot_framebuffer(fb);
    {
        let mut boot = BOOT_GENERIC.lock();
        if boot.is_none() {
            *boot = Some(fb);
        }
    }
    scanout_access::replace(|| {
        GENERIC_PHYS.store(fb.addr, core::sync::atomic::Ordering::Release);
        *GENERIC_FB.lock() = Some(fb);
    });
}

/// Adopt the external DisplayPort scanout the AMD display pipeline publishes,
/// if one is streaming, replacing the generic framebuffer the console draws to.
///
/// The pipeline cannot call into this crate — this crate already calls into it,
/// and the dependency only runs one way — so adoption is a pull rather than a
/// push. It is also deliberately a decision made here: a scanout is published
/// only once a stream is actually running, but whether the console should move
/// to it is a policy question this layer owns.
///
/// Returns whether a scanout was adopted. The boot framebuffer recorded for the
/// display handoff is left alone, so a later teardown can still find it.
pub fn adopt_external_scanout() -> bool {
    // The pull entry samples the AMD publication; Intel adoption
    // arrives through the scanout observer instead.
    #[cfg(feature = "amdgpu")]
    {
        let Some(fb) = narf_drivers_gpu::amdgpu_dcn_display::active_scanout() else {
            return false;
        };
        adopt(fb)
    }
    #[cfg(not(feature = "amdgpu"))]
    {
        false
    }
}
/// Kernel mappings made for adopted scanouts, as (phys, len, va). Never
/// unmapped. CPU views lease their publication epoch; withdrawal waits for
/// old epochs before a provider may consider reclaiming the backing memory.
static ADOPTED_MAPS: narf_lib::sync::IrqSafeSpinLock<[Option<(u64, u64, u64)>; 8]> =
    narf_lib::sync::IrqSafeSpinLock::new([None; 8]);

/// A dereferenceable view of a scanout published by its bus-physical address
/// (the convention of the boot framebuffer and the AMD external scanouts).
/// `GenericFb::framebuffer` casts `addr` to a pointer, so installing the
/// physical address itself would write through an unmapped address.
fn map_scanout(
    fb: narf_graphics_driver::generic::GenericFb,
) -> Option<narf_graphics_driver::generic::GenericFb> {
    use narf_memory::ioremap::{ioremap, MmioAttrs};
    let len = (u64::from(fb.pitch) * u64::from(fb.height) + 0xfff) & !0xfff;
    let cached = ADOPTED_MAPS
        .lock()
        .iter()
        .flatten()
        .find(|&&(phys, mapped, _)| phys == fb.addr && mapped >= len)
        .map(|&(_, _, va)| va);
    let va = match cached {
        Some(va) => va,
        None => {
            let attrs = MmioAttrs::WriteCombining;
            // SAFETY: the publisher retains this device/boot framebuffer range
            // for as long as it is published and beyond; it is never RAM the
            // allocator could hand out. The mapping is kept for good.
            let m = unsafe { ioremap(fb.addr, len, attrs) }.ok()?;
            let mut maps = ADOPTED_MAPS.lock();
            if let Some(slot) = maps.iter_mut().find(|m| m.is_none()) {
                *slot = Some((fb.addr, len, m.va()));
            }
            m.va()
        }
    };
    Some(narf_graphics_driver::generic::GenericFb::new(
        va, fb.width, fb.height, fb.pitch, fb.bpp,
    ))
}
fn adopt(fb: narf_graphics_driver::generic::GenericFb) -> bool {
    if fb.addr == 0 || fb.width == 0 || fb.height == 0 || fb.pitch == 0 {
        return false;
    }
    let Some(mapped) = map_scanout(fb) else {
        return false;
    };
    let mut installed = false;
    scanout_access::replace(|| {
        // A pull adoption may have raced withdrawal while mapping the range.
        // Publication changes ACTIVE before invoking its observer, so a stale
        // pull either fails here or precedes that observer's replacement.
        #[cfg(feature = "amdgpu")]
        let amd = narf_drivers_gpu::amdgpu_dcn_display::active_scanout();
        #[cfg(not(feature = "amdgpu"))]
        let amd: Option<narf_graphics_driver::generic::GenericFb> = None;
        #[cfg(feature = "intel")]
        let intel = narf_drivers_gpu::intel_gpu::active_scanout_generic();
        #[cfg(not(feature = "intel"))]
        let intel: Option<narf_graphics_driver::generic::GenericFb> = None;
        let boot = *BOOT_GENERIC.lock();
        if ![amd, intel, boot].into_iter().flatten().any(|f| {
            (f.addr, f.width, f.height, f.pitch, f.bpp)
                == (fb.addr, fb.width, fb.height, fb.pitch, fb.bpp)
        }) {
            return;
        }
        GENERIC_PHYS.store(fb.addr, core::sync::atomic::Ordering::Release);
        *GENERIC_FB.lock() = Some(mapped);
        installed = true;
    });
    installed
}
/// Put the console back on the framebuffer it booted with. Used when an adopted
/// external scanout goes away: its memory is about to be released, so continuing
/// to draw there would write into whatever claims it next.
pub fn restore_boot_scanout() -> bool {
    let boot = *BOOT_GENERIC.lock();
    if boot.is_some_and(adopt) {
        return true;
    }
    clear_generic();
    false
}

fn clear_generic() {
    scanout_access::replace(|| {
        GENERIC_PHYS.store(0, core::sync::atomic::Ordering::Release);
        *GENERIC_FB.lock() = None;
    });
}
/// The console draws to exactly the scanout a driver published.
pub(crate) fn adopted_external_scanout() -> bool {
    #[cfg(any(feature = "amdgpu", feature = "intel"))]
    let phys = GENERIC_PHYS.load(core::sync::atomic::Ordering::Acquire);
    #[cfg(feature = "amdgpu")]
    let amd =
        narf_drivers_gpu::amdgpu_dcn_display::active_scanout().is_some_and(|p| phys == p.addr);
    #[cfg(not(feature = "amdgpu"))]
    let amd = false;
    #[cfg(feature = "intel")]
    let intel =
        narf_drivers_gpu::intel_gpu::active_scanout_generic().is_some_and(|p| phys == p.addr);
    #[cfg(not(feature = "intel"))]
    let intel = false;
    amd || intel
}
/// The adopted external scanout as a DRM blit target, through its kernel
/// mapping. Only a driver-published scanout that the console actually adopted
/// qualifies: the boot framebuffer keeps its existing fbdev-only behaviour,
/// and nothing here is exposed to a userspace mmap.
fn external_scanout_geom() -> Option<narf_drivers_gpu::drm_fb_hook::ScanoutGeom> {
    #[cfg(feature = "amdgpu")]
    let amd = narf_drivers_gpu::amdgpu_dcn_display::active_scanout();
    #[cfg(not(feature = "amdgpu"))]
    let amd: Option<narf_graphics_driver::generic::GenericFb> = None;
    #[cfg(feature = "intel")]
    let intel = narf_drivers_gpu::intel_gpu::active_scanout_generic();
    #[cfg(not(feature = "intel"))]
    let intel: Option<narf_graphics_driver::generic::GenericFb> = None;
    let published = amd.or(intel)?;
    // Compare with this publication, not a second ACTIVE sample that could
    // already name the next front. The caller leases GENERIC_FB under the
    // replacement gate, so its mapping cannot change during this query.
    if GENERIC_PHYS.load(core::sync::atomic::Ordering::Acquire) != published.addr {
        return None;
    }
    let fb = (*GENERIC_FB.lock())?;
    if fb.bpp != 32
        || (fb.width, fb.height, fb.pitch) != (published.width, published.height, published.pitch)
    {
        return None;
    }
    Some(narf_drivers_gpu::drm_fb_hook::ScanoutGeom {
        phys: published.addr,
        width: fb.width,
        height: fb.height,
        stride_bytes: fb.pitch,
        virt: fb.addr,
    })
}

/// The permanent boot framebuffer is a valid kernel copy destination even
/// after its address has been rebased to an ioremap. This does not grant a
/// userspace mmap of that mapping. An adopted replacement must instead pass
/// the external owner's publication/lifetime checks above.
fn boot_scanout_geom() -> Option<narf_drivers_gpu::drm_fb_hook::ScanoutGeom> {
    let boot = (*BOOT_GENERIC.lock())?;
    let fb = (*GENERIC_FB.lock())?;
    let phys = GENERIC_PHYS.load(core::sync::atomic::Ordering::Acquire);
    if (phys, fb.width, fb.height, fb.pitch, fb.bpp)
        != (boot.addr, boot.width, boot.height, boot.pitch, boot.bpp)
        || phys == 0
        || fb.addr == 0
        || fb.width == 0
        || fb.height == 0
        || fb.bpp != 32
        || fb.pitch % 4 != 0
        || fb.pitch < fb.width.checked_mul(4)?
    {
        return None;
    }
    let len = u64::from(fb.pitch.checked_mul(fb.height)?);
    phys.checked_add(len)?;
    fb.addr.checked_add(len)?;
    Some(narf_drivers_gpu::drm_fb_hook::ScanoutGeom {
        phys,
        width: fb.width,
        height: fb.height,
        stride_bytes: fb.pitch,
        virt: fb.addr,
    })
}

/// Called under the DRM copy path's scanout epoch lease, which pins the
/// selected mapping until the CPU finishes writing it.
fn drm_scanout_geom() -> Option<narf_drivers_gpu::drm_fb_hook::ScanoutGeom> {
    if drawing_paused() {
        return None;
    }
    let Some(info) = fbdev_info() else {
        return external_scanout_geom().or_else(boot_scanout_geom);
    };
    Some(narf_drivers_gpu::drm_fb_hook::ScanoutGeom {
        phys: info.phys,
        width: info.width,
        height: info.height,
        stride_bytes: info.stride_bytes,
        virt: 0,
    })
}
/// Observer for the AMD display pipeline's external scanout.
///
/// Moving the console to a newly lit external display is this layer's policy
/// call, not the GPU driver's: a laptop user plugging in a monitor wants output
/// there, and the internal panel keeps showing its last frame rather than
/// blanking. When the stream goes away the console goes back to the boot
/// framebuffer, because the scanout memory is about to be released.
#[cfg(any(feature = "amdgpu", feature = "intel"))]
fn external_scanout_changed(scanout: Option<narf_graphics_driver::generic::GenericFb>) {
    // The display driver calls this from its own domain, and the console's
    // tasks use what is set up here.
    narf_lib::sync::with_shared_alloc(|| match scanout {
        Some(fb) => {
            if !adopt(fb) {
                // Never leave the withdrawn mapping reachable if mapping the
                // replacement failed. Restoration can also clear it entirely.
                restore_boot_scanout();
            }
        }
        None => {
            restore_boot_scanout();
        }
    });
}

/// Rebase the generic-FB's base address to a remapped virt (e.g.
/// the WC ioremap result). Preserves width/height/pitch/bpp;
/// future `framebuffer()` calls will return a Framebuffer that
/// writes to `new_addr` instead of the original bus-phys.
///
/// No-op when no GenericFb is registered. Single-threaded boot
/// context only.
pub fn rebase_generic(new_addr: u64) {
    scanout_access::replace(|| {
        if let Some(fb) = GENERIC_FB.lock().as_mut() {
            fb.addr = new_addr;
        }
    });
}

/// Bus-physical base of the generic FB, as registered. Unaffected by
/// [`rebase_generic`], so it stays correct however many times the mapping
/// is rebased. `None` when no GenericFb is registered.
pub fn generic_phys() -> Option<u64> {
    match GENERIC_PHYS.load(core::sync::atomic::Ordering::Acquire) {
        0 => None,
        p => Some(p),
    }
}

/// Backend-agnostic scanout view for the boot-provided linear FB.
#[derive(Debug)]
struct GenericScanout;

impl FbScanout for GenericScanout {
    fn width(&self) -> u32 {
        GENERIC_FB.lock().as_ref().map(|f| f.width).unwrap_or(0)
    }
    fn height(&self) -> u32 {
        GENERIC_FB.lock().as_ref().map(|f| f.height).unwrap_or(0)
    }
    fn stride(&self) -> u32 {
        GENERIC_FB.lock().as_ref().map(|f| f.stride()).unwrap_or(0)
    }
    fn format(&self) -> PixelFormat {
        PixelFormat::XRGB8888
    }
    fn name(&self) -> &'static str {
        "generic-fb"
    }
    fn flush(&self, _x: u32, _y: u32, _w: u32, _h: u32) {
        // An adopted Navi48 scanout is written through the BAR and HDP; its
        // owner publishes the flush. Boot/GOP and DCN314 scanouts have none.
        #[cfg(feature = "amdgpu")]
        narf_drivers_gpu::amdgpu_dcn_display::flush_active_scanout();
        // An Intel external route under Panel Replay exits replay for it
        // (frontbuffer tracking); a no-op otherwise.
        #[cfg(feature = "intel")]
        narf_drivers_gpu::intel_gpu::flush_active_scanout();
    }
    unsafe fn framebuffer(&self) -> Framebuffer {
        GENERIC_FB
            .lock()
            .as_ref()
            .map(|f| {
                // SAFETY: register_generic caller asserts addr/size validity.
                unsafe { f.framebuffer() }
            })
            .unwrap_or_else(|| {
                // SAFETY: a cached writer can outlive withdrawal on a machine
                // without a boot framebuffer. A zero-sized view is never
                // dereferenced by the bounds-checked drawing operations.
                unsafe { Framebuffer::new(core::ptr::NonNull::dangling().as_ptr(), 0, 0, 0) }
            })
    }
}

/// Picker. Prefers a test scanout (when installed) for hermetic
/// smokes; otherwise bochs (no command-queue tax) when its BAR is
/// reachable; otherwise virtio-gpu. Returns `None` when none of
/// the above is available.
///
/// The test-scanout branch leaks a 'static reference via a
/// trick: we re-cast the lock contents' address. Since the
/// TEST_SCANOUT static lives forever and the contained TestScanout
/// is moved-only via `install_test_scanout` / `clear_test_scanout`
/// (no other path mutates the slot), the resulting `&'static`
/// stays valid until clear_test_scanout runs.
pub fn select_active() -> Option<&'static dyn FbScanout> {
    if drawing_paused() {
        return None;
    }
    {
        let g = TEST_SCANOUT.lock();
        if let Some(s) = g.as_ref() {
            let ptr: *const TestScanout = s as *const TestScanout;
            // SAFETY: `ptr` points at the `Some(...)` interior of the static
            // TEST_SCANOUT IrqSafeSpinLock<Option<TestScanout>>. The static
            // lives forever and the slot is only mutated by
            // install_test_scanout / clear_test_scanout, so the `&'static`
            // re-cast stays valid while the slot remains Some. Smokes
            // install + use + clear within a single single-CPU test boundary,
            // so no concurrent mutation of the slot occurs.
            // SAFETY: Valid memory or trusted environment
            return Some(unsafe { &*ptr });
        }
    }
    // Native AMD GPU wins over QEMU bochs / virtio-gpu when both
    // Prefer the Limine GOP "generic-fb" scanout when registered:
    // the bootloader already painted into it at known-good
    // dimensions, and the kernel's early-fb console install has
    // verified it's writeable from the BSP. amdgpu's `current_mode`
    // returns Some on a UEFI-passive mode regardless of whether
    // DCN bring-up actually wired the scanout, which on real Zen2
    // silicon makes the FB-console hook re-bind at Stage::Late to
    // an amdgpu scanout whose backing isn't actually live —
    // observable as "boot reaches `scheduler: spawning 1 task`
    // then no further FB output, no shell prompt". Keep using
    // GENERIC until amdgpu can prove it owns a working scanout
    // (firmware-loaded + post-set_mode), tracked separately.
    if GENERIC_FB.lock().is_some() {
        return Some(&GENERIC);
    }
    #[cfg(feature = "amdgpu")]
    if narf_drivers_gpu::amdgpu_platform::mapped_console_scanout().is_some() {
        return Some(&AMDGPU);
    }
    if narf_graphics_driver::bochs::is_probed() {
        let reachable =
            narf_graphics_driver::bochs::with_controller(|d| d.fb_reachable()).unwrap_or(false);
        if reachable {
            return Some(&BOCHS);
        }
    }
    if narf_drivers_virtio::gpu_pci::is_probed() {
        let ready =
            narf_drivers_virtio::gpu_pci::with_controller(|d| d.is_ready()).unwrap_or(false);
        if ready {
            return Some(&VIRTIO_GPU);
        }
    }
    #[cfg(feature = "intel")]
    if narf_drivers_gpu::intel_gpu::is_probed() {
        let mode_ok = narf_drivers_gpu::intel_gpu::with_controller(|d| d.current_mode().is_some())
            .unwrap_or(false);
        if mode_ok {
            return Some(&INTEL_GPU);
        }
    }
    None
}

// ── fbdev (`/dev/fb0`) backing ──────────────────────────────────────

/// Geometry + physical backing of the active scanout, for the Linux
/// `/dev/fb0` framebuffer device. All fields describe the live
/// scanout the picker selected; `phys` is the base of the pixel
/// buffer to alias into a userspace `mmap`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct FbdevInfo {
    /// Physical base address of the scanout pixel buffer.
    pub phys: u64,
    /// Visible width in pixels.
    pub width: u32,
    /// Visible height in pixels.
    pub height: u32,
    /// Bytes per scanline (`stride_pixels * 4` for XRGB8888).
    pub stride_bytes: u32,
    /// Bits per pixel (32 — XRGB8888).
    pub bpp: u32,
}

impl FbdevInfo {
    /// Total bytes of the scanout buffer (`stride_bytes * height`),
    /// rounded up to a page — the size a `/dev/fb0` mmap covers.
    pub fn map_len(&self) -> usize {
        let raw = self.stride_bytes as usize * self.height as usize;
        (raw + 0xFFF) & !0xFFF
    }
}

/// Query the active scanout for `/dev/fb0`. Returns `None` when no
/// scanout is selected yet, or the selected backend can't expose a
/// directly-mappable physical buffer (`phys_base() == None`).
pub fn fbdev_info() -> Option<FbdevInfo> {
    let s = select_active()?;
    let phys = s.phys_base()?;
    let width = s.width();
    let height = s.height();
    if width == 0 || height == 0 {
        return None;
    }
    Some(FbdevInfo {
        phys,
        width,
        height,
        stride_bytes: s.stride().checked_mul(4)?,
        bpp: 32,
    })
}

/// Flush the whole active scanout to the host display. No-op for
/// direct-MMIO backends (bochs); on virtio-gpu this issues
/// TRANSFER_TO_HOST_2D + RESOURCE_FLUSH so a `/dev/fb0` writer's
/// pixels become visible.
pub fn fbdev_flush() {
    if let Some(s) = select_active() {
        s.flush(0, 0, s.width(), s.height());
    }
}

// ── cap typing ──────────────────────────────────────────────────────

/// Capability subject for FbScanout. `Cap<FbScanoutCap, Write>`
/// gives draw access; `Cap<FbScanoutCap, Read>` gives query-only.
#[derive(Debug)]
pub enum FbScanoutCap {}

impl CapType for FbScanoutCap {
    const KIND: CapKind = CapKind::FbScanout;
}

/// Mint a fresh write-capable FbScanout cap via the bootstrap
/// authority. Later cap holders narrow rights via the lattice
/// (e.g. derive `Read` from this `Write`).
pub fn bootstrap_writer() -> Cap<FbScanoutCap, Write> {
    Cap::<FbScanoutCap, Write>::bootstrap_with(&crate::creator::creator())
        .expect("creator-gated mint (#1538)")
}

// ── bounds-checked drawing primitives ───────────────────────────────

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub w: u32,
    pub h: u32,
}

impl Rect {
    pub const fn new(x: u32, y: u32, w: u32, h: u32) -> Self {
        Self { x, y, w, h }
    }
    /// Clip this rect against the supplied bounds. Returns the
    /// intersection or `None` if the rects don't overlap.
    pub fn clip(self, fb_w: u32, fb_h: u32) -> Option<Self> {
        if self.x >= fb_w || self.y >= fb_h || self.w == 0 || self.h == 0 {
            return None;
        }
        let x_end = self.x.saturating_add(self.w).min(fb_w);
        let y_end = self.y.saturating_add(self.h).min(fb_h);
        Some(Self {
            x: self.x,
            y: self.y,
            w: x_end - self.x,
            h: y_end - self.y,
        })
    }
}

/// Fail kinds for `FbWriter` operations.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FbWriteError {
    NoActiveScanout,
    OutOfBounds,
}

/// Cap-gated writer. Holders can fill rectangles and flush regions
/// to the active scanout.
#[derive(Debug)]
pub struct FbWriter {
    scanout: &'static dyn FbScanout,
    /// Holding the cap by-value ensures the writer can only exist
    /// while the cap is live; cap revocation invalidates this
    /// writer at construction time (we re-check at every op).
    cap: Cap<FbScanoutCap, Write>,
}

impl FbWriter {
    /// Construct from an existing Write cap. Returns
    /// `NoActiveScanout` if no backend has probed.
    pub fn new(cap: Cap<FbScanoutCap, Write>) -> Result<Self, FbWriteError> {
        let scanout = select_active().ok_or(FbWriteError::NoActiveScanout)?;
        Ok(Self { scanout, cap })
    }

    pub fn width(&self) -> u32 {
        self.scanout.width()
    }
    pub fn height(&self) -> u32 {
        self.scanout.height()
    }
    pub fn name(&self) -> &'static str {
        self.scanout.name()
    }

    /// Validate cap is still live; returns `Err` if revoked.
    fn check_live(&self) -> Result<(), FbWriteError> {
        if drawing_paused() {
            return Err(FbWriteError::NoActiveScanout);
        }
        self.cap
            .check_live()
            .map_err(|_| FbWriteError::NoActiveScanout)
    }

    /// Fill a rectangle with `pixel`. Out-of-bounds rects are clipped;
    /// fully-off-screen rects return `OutOfBounds` rather than silently
    /// no-op'ing — callers should detect this at the API boundary.
    pub fn fill(&self, rect: Rect, pixel: Pixel32) -> Result<(), FbWriteError> {
        self.check_live()?;
        let clipped = rect
            .clip(self.scanout.width(), self.scanout.height())
            .ok_or(FbWriteError::OutOfBounds)?;
        // SAFETY: cap-checked above; FbWriter owns exclusive Write.
        let mut fb = unsafe { self.scanout_for_cursor() };
        fb.fill_rect(clipped.x, clipped.y, clipped.w, clipped.h, pixel);
        Ok(())
    }

    /// Push a rect to the host display (matters on virtio-gpu).
    pub fn flush(&self, rect: Rect) -> Result<(), FbWriteError> {
        self.check_live()?;
        let clipped = rect
            .clip(self.scanout.width(), self.scanout.height())
            .ok_or(FbWriteError::OutOfBounds)?;
        self.scanout
            .flush(clipped.x, clipped.y, clipped.w, clipped.h);
        Ok(())
    }

    /// Blit a row-major XRGB8888 source buffer into `rect`.
    /// `src.len()` must equal `rect.w * rect.h`. Out-of-bounds
    /// rects are clipped; the source is sub-sampled accordingly
    /// (top-left aligned at the unclipped origin).
    ///
    /// Kernel-side primitive for callers that already have the
    /// pixels in a `&[Pixel32]`. Userspace producers go through
    /// `blit_from_shmem` via `TAG_BLIT` instead.
    pub fn blit(&self, rect: Rect, src: &[Pixel32]) -> Result<(), FbWriteError> {
        self.check_live()?;
        if src.len() != (rect.w as usize) * (rect.h as usize) {
            return Err(FbWriteError::OutOfBounds);
        }
        let clipped = rect
            .clip(self.scanout.width(), self.scanout.height())
            .ok_or(FbWriteError::OutOfBounds)?;
        // Offsets into `src` accounting for the clip. Clipping can
        // shrink the rect from any edge; preserve the unclipped
        // origin so a partially-offscreen blit still places its
        // visible pixels at the right place.
        let dx = (clipped.x - rect.x) as usize;
        let dy = (clipped.y - rect.y) as usize;
        // SAFETY: cap-checked above; FbWriter owns exclusive Write.
        let mut fb = unsafe { self.scanout_for_cursor() };
        for row in 0..clipped.h {
            for col in 0..clipped.w {
                let s = src[(dy + row as usize) * (rect.w as usize) + (dx + col as usize)];
                fb.draw_pixel(clipped.x + col, clipped.y + row, s);
            }
        }
        Ok(())
    }

    /// Blit from a `narf-shmem` region of process `owner`. `buffer` is
    /// the shmem handle; `src_offset` is the byte offset of the top-left
    /// source pixel; `src_stride` is bytes per source row
    /// (typically `w * 4`, but may be larger to blit a sub-rect
    /// of a wider image). The source format is XRGB8888, and both are
    /// whole pixels.
    ///
    /// Out-of-bounds destination rects are clipped; clipped
    /// pixels skip the source read so an off-screen edge of the
    /// blit doesn't fault on a missing shmem byte.
    pub fn blit_from_shmem(
        &self,
        rect: Rect,
        owner: u64,
        buffer: u64,
        src_offset: u32,
        src_stride: u32,
    ) -> Result<(), FbWriteError> {
        self.check_live()?;
        if src_stride < rect.w.saturating_mul(4) || (src_offset | src_stride) % 4 != 0 {
            return Err(FbWriteError::OutOfBounds);
        }
        // Held to the end, so that the pages stay while they are read.
        let source = narf_shmem::pin(buffer, owner).ok_or(FbWriteError::OutOfBounds)?;
        let clipped = rect
            .clip(self.scanout.width(), self.scanout.height())
            .ok_or(FbWriteError::OutOfBounds)?;
        let dx = clipped.x - rect.x;
        let dy = clipped.y - rect.y;
        // Pre-validate the deepest source byte: if the buffer is
        // too small or the handle is bogus, fail before any pixel
        // lands on the scanout.
        let last_row = dy + clipped.h - 1;
        let last_col = dx + clipped.w - 1;
        let last_off =
            src_offset as u64 + last_row as u64 * src_stride as u64 + last_col as u64 * 4 + 3;
        if source.phys_at(last_off).is_none() {
            return Err(FbWriteError::OutOfBounds);
        }
        // SAFETY: cap-checked above; FbWriter owns exclusive Write.
        let mut fb = unsafe { self.scanout_for_cursor() };
        for row in 0..clipped.h {
            let row_base =
                src_offset as u64 + (dy + row) as u64 * src_stride as u64 + dx as u64 * 4;
            for col in 0..clipped.w {
                let off = row_base + col as u64 * 4;
                // SAFETY: identity-mapped low-RAM frame; we
                // pre-validated `last_off`, so every (row, col)
                // pair within the clipped region maps to a valid
                // phys we own (kernel-allocated shmem frames).
                let phys = match source.phys_at(off) {
                    Some(p) => p,
                    None => return Err(FbWriteError::OutOfBounds),
                };
                // SAFETY: `phys` was just resolved by `phys_at` for this in-bounds
                // (row, col) offset, so it is a valid direct-mapped address of a
                // shmem frame that `source` keeps; the 4-byte u32 read is within
                // that frame and naturally aligned (offset is a multiple of 4).
                // SAFETY: Valid memory or trusted environment
                let pix = unsafe {
                    core::ptr::read_volatile(narf_memory::PhysAddr::new(phys).kernel_ptr::<u32>())
                };
                fb.draw_pixel(clipped.x + col, clipped.y + row, Pixel32(pix));
            }
        }
        Ok(())
    }
}

/// Read-only view of the active scanout's geometry. Doesn't take a
/// cap because dimensions are not sensitive — callers needing
/// stricter access mint a `Cap<FbScanoutCap, Read>`.
#[derive(Copy, Clone, Debug)]
pub struct ScanoutInfo {
    pub width: u32,
    pub height: u32,
    pub stride: u32,
    pub format: PixelFormat,
    pub name: &'static str,
}

pub fn info() -> Option<ScanoutInfo> {
    let s = select_active()?;
    Some(ScanoutInfo {
        width: s.width(),
        height: s.height(),
        stride: s.stride(),
        format: s.format(),
        name: s.name(),
    })
}

/// Cached `FbWriter` for the synchronous drain pump. Constructed
/// **once** at boot via `init_pump_writer` (under
/// `register_initcalls`'s `fb-drain-task` step). The pump reads
/// it through `UnsafeCell` because `FbWriter` is not `Sync` —
/// safety relies on the pump-call discipline below.
///
/// Why static: `Cap::bootstrap_with` allocates a fresh object-table
/// slot on every call. The pump fires from `sys_sleep`'s busy-
/// wait at ~3 kHz; minting a cap per call grows the cap table
/// without bound and eventually wedges allocation.
static PUMP_WRITER: PumpWriterCell = PumpWriterCell::new();

struct PumpWriterCell(core::cell::UnsafeCell<Option<FbWriter>>);

// SAFETY: PUMP_WRITER is written exactly once during boot
// (single-threaded init), then read-only thereafter from sys_sleep
// pump callers. Concurrent pump invocations only call
// `drain_task::drain_once(&FbWriter)` which takes `&self`; no
// mutation crosses cores.
unsafe impl Sync for PumpWriterCell {}

impl PumpWriterCell {
    const fn new() -> Self {
        Self(core::cell::UnsafeCell::new(None))
    }
}

/// Synchronous drain pump for the userspace `sys_sleep` hook.
/// Reads the boot-cached writer and runs one drain pass; cheap
/// on empty rings.
fn fb_drain_pump() {
    if drawing_paused() {
        return;
    }
    // SAFETY: PUMP_WRITER is initialised once at boot before any
    // user task calls sys_sleep (the FB-drain initcall runs in
    // Stage::Late which precedes user-task spawn). After that
    // it's read-only.
    // SAFETY: Valid memory or trusted environment
    let opt = unsafe { &*PUMP_WRITER.0.get() };
    if let Some(w) = opt.as_ref() {
        let _ = drain_task::drain_once(w);
    }
}

/// One-shot initialiser for `PUMP_WRITER`. Called from the
/// `fb-drain-task` initcall after `FbWriter::new` succeeds for
/// the spawned drain future. Idempotent: only the first call
/// stores; subsequent calls are silently dropped.
fn init_pump_writer(writer: FbWriter) {
    static DONE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);
    if DONE
        .compare_exchange(
            false,
            true,
            core::sync::atomic::Ordering::AcqRel,
            core::sync::atomic::Ordering::Acquire,
        )
        .is_ok()
    {
        // SAFETY: first-and-only writer; no concurrent reader yet
        // (the pump can't fire before `register_initcalls`
        // completes Stage::Late).
        // SAFETY: Valid memory or trusted environment
        unsafe {
            *PUMP_WRITER.0.get() = Some(writer);
        }
    }
}

/// Borrow the boot-cached pump writer if one was installed.
/// `None` before `fb-drain-task` runs, or when no scanout was
/// active. Used by the cursor sleep-pump tick to avoid minting a
/// fresh `Cap::bootstrap_with` per call.
pub(crate) fn pump_writer_ref() -> Option<&'static FbWriter> {
    if drawing_paused() {
        return None;
    }
    // SAFETY: PUMP_WRITER is initialised once at boot; subsequent
    // accesses are read-only. The returned reference is valid for
    // the lifetime of the static.
    // SAFETY: Valid memory or trusted environment
    unsafe { (&*PUMP_WRITER.0.get()).as_ref() }
}

impl FbWriter {
    /// Lease the underlying `Framebuffer` for drawing or cursor reads.
    /// `pub(crate)` because direct framebuffer access bypasses the
    /// cap-checked write helpers. The lease pins the mapping until the
    /// last access finishes, even when another CPU withdraws the display.
    ///
    /// # Safety
    /// Caller must ensure no other agent holds a `Framebuffer`
    /// view of the same scanout for the lifetime of the returned
    /// value (FbWriter is the FB owner; concurrent draws by other
    /// FbWriters race the underlying MMIO). Do not extract the framebuffer
    /// from its lease or yield/await while holding it.
    pub(crate) unsafe fn scanout_for_cursor(&self) -> scanout_access::View<Framebuffer> {
        // SAFETY: generic mapping replacements use the same epoch lock. The
        // caller keeps the lease for the complete access and excludes writers.
        unsafe {
            scanout_access::snapshot(|| {
                if drawing_paused() {
                    // A paused cached cursor/status writer gets an empty
                    // view. All Framebuffer operations clip before access;
                    // no pointer from the previous scanout escapes this epoch.
                    Framebuffer::new(core::ptr::NonNull::<u32>::dangling().as_ptr(), 0, 0, 0)
                } else {
                    self.scanout.framebuffer()
                }
            })
        }
    }

    /// Mutable variant for the status panel's `draw_string_8x8`
    /// pass (which takes `&mut Framebuffer`). Same exclusivity
    /// caveat as `scanout_for_cursor`; called once at end of boot
    /// before user tasks tighten contention.
    ///
    /// # Safety
    /// Same as `scanout_for_cursor`.
    pub(crate) unsafe fn scanout_for_cursor_mut(&self) -> scanout_access::View<Framebuffer> {
        // SAFETY: forwarded to caller.
        unsafe { self.scanout_for_cursor() }
    }
}

/// Stage::Late initcall: log which backend won the picker, then
/// run a small kernel-resident producer→ring→consumer→FB demo
/// that proves the architectural chain end-to-end. The demo is
/// the same pattern a userspace process will eventually use over
/// an mmap'd DrawRing; only the page-source differs.
pub fn register_initcalls() {
    use narf_init::{InitResult, Stage};
    #[cfg(feature = "intel")]
    narf_init::register(Stage::Subsys, "fb-intel-lnl-reset-exclusion", || {
        narf_drivers_gpu::intel_gpu::install_lnl_boot_scanout_exclusion(
            exclude_boot_framebuffer_for_lnl,
        );
        InitResult::Ok
    });
    // Register the actual handoff during Subsys so it follows the firmware
    // scans, console installation and other statically registered Late calls.
    // It still runs before executor polling and all userspace framebuffer maps.
    #[cfg(feature = "amdgpu")]
    narf_init::register(Stage::Subsys, "fb-amdgpu-handoff-register", || {
        narf_init::register_with_budget(
            Stage::Late,
            "amdgpu-discrete-firmware",
            amdgpu_boot::start,
            30_000,
        );
        InitResult::Ok
    });
    // Install the userspace FB syscall vtable now so a userspace
    // process can SYS_FB_CONNECT as soon as it runs. (Stage::Subsys
    // runs before Stage::Late, but install_core_syscalls also
    // hasn't run yet; the vtable install is idempotent and
    // userspace can't dispatch into FB syscalls until both are in
    // place.)
    narf_init::register(Stage::Subsys, "fb-syscall-vtable", || {
        narf_userspace::handlers::install_fb_syscall_vtable(registry::syscall_vtable());
        InitResult::Ok
    });
    // Process-exit observer: reap any FB connections the dying
    // process held. Without this, a crashed userspace leaks ring
    // pages + handle entries until reboot.
    narf_init::register(Stage::Subsys, "fb-exit-observer", || {
        narf_userspace::user_task::register_process_exit_observer(|pid, _tid| {
            let closed = registry::disconnect_all_for_pid(pid);
            narf_userspace::handlers::release_fb_console(closed);
        });
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "fb-scanout-picker", || {
        if let Some(s) = select_active() {
            INIT_BACKEND_NAME.store(s.name().as_ptr() as usize, Ordering::Release);
            INIT_BACKEND_LEN.store(s.name().len(), Ordering::Release);
            InitResult::Ok
        } else {
            InitResult::NotPresent
        }
    });
    // Install the DRM fbdev hook so the GPU driver's dumb-buffer SETCRTC
    // can blit into the live scanout without a circular crate dependency.
    // The hook is a function pointer; installing it once during Stage::Late
    // (single-CPU, non-IRQ) is safe.
    // Follow the external display the AMD pipeline brings up. Same shape as the
    // DRM fbdev hook below: a function pointer installed once during Stage::Late,
    // so the dependency on the GPU driver stays one-way.
    narf_init::register(Stage::Late, "fb-external-scanout", || {
        #[cfg(feature = "amdgpu")]
        narf_drivers_gpu::amdgpu_dcn_display::register_scanout_observer(external_scanout_changed);
        // Same observer follows the Intel lane-1 publication.
        #[cfg(feature = "intel")]
        narf_drivers_gpu::intel_gpu::register_scanout_observer(external_scanout_changed);
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "drm-fb-hook", || {
        fn flush() {
            fbdev_flush();
        }
        // SAFETY: single-CPU Stage::Late initcall; no concurrent reader.
        // SAFETY: Valid memory or trusted environment
        unsafe {
            narf_drivers_gpu::drm_fb_hook::install_drm_fb_hook(drm_scanout_geom, flush);
        }
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "fb-drain-task", || {
        if select_active().is_none() {
            return InitResult::NotPresent;
        }
        let cap = bootstrap_writer();
        let writer = match FbWriter::new(cap) {
            Ok(w) => w,
            Err(_) => return InitResult::Error("FbWriter::new"),
        };
        let pump_cap = bootstrap_writer();
        if let Ok(pump_writer) = FbWriter::new(pump_cap) {
            init_pump_writer(pump_writer);
            narf_userspace::handlers::sleep_pumps::register(fb_drain_pump);
        }
        // Timer-driven drain loop: drains all registered FB
        // command rings + repaints the status panel at ~60 Hz.
        // Sleeps between frames so init/shell/driver pumps run
        // in the gaps. Replaces the old self-wake (wake_by_ref
        // + Pending) shape that busy-looped the executor — on
        // QEMU the scheduler had enough slack to interleave;
        // on real silicon where MMIO costs orders of magnitude
        // more per write, the self-wake starved init and the
        // shell prompt never appeared. Preempt-from-trap was
        // capping the symptom on QEMU but couldn't on real HW.
        let _ = narf_scheduler::spawn_stackful(drain_task::drain_loop(writer));
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "fb-status-refresh", || {
        if select_active().is_none() {
            return InitResult::NotPresent;
        }
        let cap = bootstrap_writer();
        let writer = match FbWriter::new(cap) {
            Ok(w) => w,
            Err(_) => return InitResult::Error("FbWriter::new"),
        };
        // status::paint is now LOCK-FREE — every value rendered is
        // an atomic load. The previous "registry::list().len()" /
        // "with_controller(...)" / "find_all_devices_by_hid" path
        // wedged real HW because IrqSafeSpinLock disables IF on
        // the waiter; a driver mid-MMIO holding any registry lock
        // froze the whole executor's CPU. The atomic-snapshot
        // rewrite means this task can paint every 250 ms without
        // ever blocking init/shell.
        //
        // The panel owns the bottom of the screen from here on: keep
        // the framebuffer console's text out of it.
        narf_graphics::console::reserve_footer(status::RESERVED_BOTTOM_PX, status::PANEL_MIN_WIDTH);
        narf_scheduler::spawn_stackful(async move {
            loop {
                // Suppress the kernel status panel while a userspace
                // compositor (DRM master) owns the scanout — otherwise it
                // bleeds kernel chrome over the desktop. A blank screen has none
                // either.
                if narf_console::fb_user_owned() || narf_console::vt::blanked() {
                    status::note_covered();
                } else {
                    status::paint(&writer);
                }
                narf_time::sleep_cycles(800_000_000).await;
            }
        });
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "fb-cursor-pump", || {
        if select_active().is_none() {
            return InitResult::NotPresent;
        }
        // Sleep-pump tick wires the cursor into the sys_sleep
        // busy-wait so the pointer keeps moving while a user
        // task is parked.
        narf_userspace::handlers::sleep_pumps::register(cursor::sleep_pump_tick);
        let cap = bootstrap_writer();
        let writer = match FbWriter::new(cap) {
            Ok(w) => w,
            Err(_) => return InitResult::Error("FbWriter::new"),
        };
        // Timer-driven cursor pump (60 Hz refresh via sleep_cycles).
        let _ = narf_scheduler::spawn_stackful(cursor::pump(writer));
        InitResult::Ok
    });
    narf_init::register(Stage::Late, "fb-client-demo", || {
        if select_active().is_none() {
            return InitResult::NotPresent;
        }
        let cap = bootstrap_writer();
        let writer = match FbWriter::new(cap) {
            Ok(w) => w,
            Err(_) => return InitResult::Error("FbWriter::new"),
        };
        // SAFETY: SPSC contract — local ring, locally-scoped halves.
        let (_ring, producer, mut consumer) = unsafe { client::allocate_singleton_ring() };
        let mut c = client::FbClient::new(producer);
        let mut total = 0u32;
        // Three fills + a flush so flush also crosses the wire.
        let _ = c.fill(Rect::new(0, 0, 4, 4), Pixel32::rgb(0xC0, 0x10, 0x10).raw());
        let _ = c.fill(Rect::new(8, 0, 4, 4), Pixel32::rgb(0x10, 0xC0, 0x10).raw());
        let _ = c.fill(Rect::new(16, 0, 4, 4), Pixel32::rgb(0x10, 0x10, 0xC0).raw());
        let _ = c.flush(Rect::new(0, 0, 24, 4));
        let (ok, err) = cmd_ring::drain(&mut consumer, &writer);
        total += ok;
        let _ = err;
        if total >= 3 {
            InitResult::Ok
        } else {
            InitResult::Error("drain stalled")
        }
    });
    // Register /dev/fb0 once a mappable scanout exists. NotPresent on
    // headless CI (no backend exposes a physical buffer).
    narf_init::register(Stage::Late, "fb-devfs", || {
        if fbdev_info().is_none() {
            return InitResult::NotPresent;
        }
        narf_filesystem::devfs::register_fb0(narf_lib::tcb_arena::TcbArc::new(
            crate::fbdev::DevFb0,
        ));
        InitResult::Ok
    });
}

/// Test helper: record the picked backend name during init so
/// smokes can assert without re-running the picker.
static INIT_BACKEND_NAME: AtomicUsize = AtomicUsize::new(0);
static INIT_BACKEND_LEN: AtomicUsize = AtomicUsize::new(0);

pub fn last_picked_backend() -> Option<&'static str> {
    let p = INIT_BACKEND_NAME.load(Ordering::Acquire) as *const u8;
    let l = INIT_BACKEND_LEN.load(Ordering::Acquire);
    if p.is_null() || l == 0 {
        return None;
    }
    // SAFETY: the AtomicUsize pair was published from a `&'static str`
    // whose pointer + length stay valid for the kernel's lifetime.
    // SAFETY: Valid memory or trusted environment
    unsafe {
        let slice = core::slice::from_raw_parts(p, l);
        Some(core::str::from_utf8_unchecked(slice))
    }
}

// Read-cap stub for completeness; used by future audit smokes.
#[allow(dead_code)]
fn _read_cap_demo(_c: Cap<FbScanoutCap, Read>) {}
