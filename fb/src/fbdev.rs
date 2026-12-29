// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! `/dev/fb0` — Linux-compatible framebuffer device node.
//!
//! Exposes the active NARF scanout as a standard Linux framebuffer:
//!   - read/write: linear access to pixel buffer (byte-offset indexed).
//!   - mmap: MAP_SHARED alias of physical frames (via FileOps::mmap_frames).
//!   - ioctl: FBIOGET_VSCREENINFO (0x4600), FBIOPUT_VSCREENINFO (0x4601),
//!     FBIOGET_FSCREENINFO (0x4602), FBIOPAN_DISPLAY (0x4606),
//!     FBIOBLANK (0x4611).
//!
//! Linux ref: `drivers/video/fbdev/core/fbmem.c`.

extern crate alloc;

use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_filesystem::{FileOps, FileType, FsError, FsFuture, Mode, Stat};

use crate::{fbdev_flush, fbdev_info};

// ── ioctl command codes (from include/uapi/linux/fb.h) ────────────────

const FBIOGET_VSCREENINFO: u32 = 0x4600;
const FBIOPUT_VSCREENINFO: u32 = 0x4601;
const FBIOGET_FSCREENINFO: u32 = 0x4602;
const FBIOPAN_DISPLAY: u32 = 0x4606;
const FBIOBLANK: u32 = 0x4611;

// ── FBIOBLANK levels (include/uapi/linux/fb.h) ─────────────────────────

const FB_BLANK_UNBLANK: usize = 0;
const FB_BLANK_NORMAL: usize = 1;
const FB_BLANK_VSYNC_SUSPEND: usize = 2;
const FB_BLANK_HSYNC_SUSPEND: usize = 3;
const FB_BLANK_POWERDOWN: usize = 4;

/// `DRM_MODE_DPMS_*` (include/uapi/drm/drm_mode.h).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Dpms {
    On,
    Standby,
    Suspend,
    Off,
}

/// The DPMS mode `drm_fb_helper_blank` (Linux b90c984d `drm_fb_helper.c`)
/// asks for at blank level `arg`, after `do_fb_ioctl`'s `-EINVAL` above
/// `FB_BLANK_POWERDOWN` (`arg` is the ioctl's unsigned long).
pub(crate) fn blank_dpms(arg: usize) -> Result<Dpms, FsError> {
    match arg {
        FB_BLANK_UNBLANK => Ok(Dpms::On),
        FB_BLANK_NORMAL | FB_BLANK_HSYNC_SUSPEND => Ok(Dpms::Standby),
        FB_BLANK_VSYNC_SUSPEND => Ok(Dpms::Suspend),
        FB_BLANK_POWERDOWN => Ok(Dpms::Off),
        _ => Err(FsError::InvalidData),
    }
}

/// `drm_client_modeset_dpms` on an atomic driver commits the crtc active
/// only for `DRM_MODE_DPMS_ON`; every other level turns it off.
pub(crate) fn blank_dpms_on(arg: usize) -> Result<bool, FsError> {
    blank_dpms(arg).map(|dpms| dpms == Dpms::On)
}

// ── wire structs (must match Linux UAPI exactly) ──────────────────────

/// `struct fb_bitfield` (12 bytes).
#[repr(C)]
#[derive(Copy, Clone, Default)]
struct WireBitfield {
    offset: u32,
    length: u32,
    msb_right: u32,
}

/// `struct fb_var_screeninfo` (160 bytes).
#[repr(C)]
#[derive(Copy, Clone, Default)]
struct WireVarScreenInfo {
    xres: u32,
    yres: u32,
    xres_virtual: u32,
    yres_virtual: u32,
    xoffset: u32,
    yoffset: u32,
    bits_per_pixel: u32,
    grayscale: u32,
    red: WireBitfield,
    green: WireBitfield,
    blue: WireBitfield,
    transp: WireBitfield,
    nonstd: u32,
    activate: u32,
    height: u32,
    width: u32,
    accel_flags: u32,
    pixclock: u32,
    left_margin: u32,
    right_margin: u32,
    upper_margin: u32,
    lower_margin: u32,
    hsync_len: u32,
    vsync_len: u32,
    sync: u32,
    vmode: u32,
    rotate: u32,
    colorspace: u32,
    reserved: [u32; 4],
}

/// `struct fb_fix_screeninfo` (80 bytes on x86_64).
/// unsigned long → u64 on x86_64.
#[repr(C)]
#[derive(Copy, Clone, Default)]
struct WireFixScreenInfo {
    id: [u8; 16],
    smem_start: u64,
    smem_len: u32,
    fb_type: u32,
    type_aux: u32,
    visual: u32,
    xpanstep: u16,
    ypanstep: u16,
    ywrapstep: u16,
    _pad0: u16,
    line_length: u32,
    _pad1: u32,
    mmio_start: u64,
    mmio_len: u32,
    accel: u32,
    capabilities: u16,
    reserved: [u16; 2],
    _pad2: u16,
}

// ── user-pointer helpers ──────────────────────────────────────────────
//
// The ioctl syscall path passes `arg` through without looking at it;
// `narf_filesystem::uaccess` checks the range and survives a fault, and a bad
// pointer is `BadAddress` (EFAULT).

/// Plain wire data: every byte of the struct belongs to a field, and every
/// byte pattern is a valid value.
///
/// # Safety
/// An implementor must be `repr(C)`, made of integers only, and free of
/// padding.
unsafe trait Wire: Copy + Default {}

// SAFETY: `repr(C)`, `u32` fields only.
unsafe impl Wire for WireVarScreenInfo {}
// SAFETY: `repr(C)`, integer fields only; the gaps Linux's struct has are the
// explicit `_pad*` fields, as the size assertion below confirms.
unsafe impl Wire for WireFixScreenInfo {}

const _: () = assert!(core::mem::size_of::<WireVarScreenInfo>() == 160);
const _: () = assert!(core::mem::size_of::<WireFixScreenInfo>() == 80);

/// Write a wire struct to the caller's memory.
///
/// # Safety
/// As [`narf_filesystem::uaccess::copy_out`]: syscall context with the
/// caller's address space active. `uptr` itself may be anything.
unsafe fn write_user<T: Wire>(uptr: usize, v: T) -> Result<(), FsError> {
    // SAFETY: `v` is live for the call and `Wire` has no padding, so all of
    // its bytes are initialised.
    let bytes = unsafe {
        core::slice::from_raw_parts((&v as *const T).cast::<u8>(), core::mem::size_of::<T>())
    };
    // SAFETY: forwarded from the caller.
    unsafe { narf_filesystem::uaccess::copy_out(uptr, bytes) }
}

/// Read a wire struct from the caller's memory.
///
/// # Safety
/// As [`write_user`].
unsafe fn read_user<T: Wire>(uptr: usize) -> Result<T, FsError> {
    let mut v = T::default();
    // SAFETY: `v` is live and exclusively borrowed, and `Wire` accepts any
    // byte pattern.
    let bytes = unsafe {
        core::slice::from_raw_parts_mut((&mut v as *mut T).cast::<u8>(), core::mem::size_of::<T>())
    };
    // SAFETY: forwarded from the caller.
    unsafe { narf_filesystem::uaccess::copy_in(uptr, bytes)? };
    Ok(v)
}

/// The framebuffer ioctls' copies refuse a pointer outside the user half with
/// `EFAULT` and leave the memory behind it alone.
#[cfg(feature = "kernel-test")]
fn smoke_fbdev_copies_refuse_non_user_pointers() -> narf_kernel_test::TestResult {
    use narf_filesystem::uaccess::kernel_test_buffers::{is_kernel_address, StrictUserCopies};
    use narf_kernel_test::TestResult;
    let mut memory = alloc::vec![0xA5u8; 160];
    let arg = memory.as_mut_ptr() as usize;
    if !is_kernel_address(arg) {
        return TestResult::Skip("the heap is not in the kernel half here");
    }
    let _strict = StrictUserCopies::new();
    for bad in [arg, 0] {
        // SAFETY: both copies refuse the pointer before touching it.
        let results = unsafe {
            [
                write_user(bad, WireFixScreenInfo::default()),
                write_user(bad, WireVarScreenInfo::default()),
                read_user::<WireVarScreenInfo>(bad).map(|_| ()),
            ]
        };
        if results.iter().any(|r| *r != Err(FsError::BadAddress)) {
            return TestResult::Fail("a bad pointer was not refused with EFAULT");
        }
    }
    if memory.iter().any(|b| *b != 0xA5) {
        return TestResult::Fail("a refused copy wrote to kernel memory");
    }
    TestResult::Pass
}
#[cfg(feature = "kernel-test")]
narf_kernel_test::kernel_test_in!("fb/fbdev", smoke_fbdev_copies_refuse_non_user_pointers);

// ── DevFb0 ───────────────────────────────────────────────────────────

/// `/dev/fb0` — character device for the active scanout.
///
/// Presents the framebuffer as a linear byte-addressable file:
/// `read`/`write` at byte offset; `mmap` aliases the physical frames.
#[derive(Debug)]
pub struct DevFb0;

impl FileOps for DevFb0 {
    /// The devfs inode of this device's `/dev` node.
    fn ino(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        narf_filesystem::devfs::char_device_inode(self.rdev())
    }

    fn read<'a>(&'a self, offset: u64, buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let n = match fbdev_info() {
                Some(info) => {
                    let map_len = info.map_len() as u64;
                    if offset >= map_len || buf.is_empty() {
                        0
                    } else {
                        let avail = (map_len - offset) as usize;
                        let n = avail.min(buf.len());
                        // SAFETY: phys is identity-mapped (KERNEL_PHYS_OFFSET==0 on
                        // x86_64); offset < map_len and n <= avail keeps the read
                        // in-bounds of the scanout buffer.
                        // SAFETY: Valid memory or trusted environment
                        unsafe {
                            let src =
                                narf_memory::PhysAddr::new(info.phys + offset).kernel_ptr::<u8>();
                            core::ptr::copy_nonoverlapping(src, buf.as_mut_ptr(), n);
                        }
                        n
                    }
                }
                None => 0,
            };
            Box::pin(async move { Ok(n) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn write<'a>(&'a self, offset: u64, buf: &'a [u8]) -> FsFuture<'a, usize> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let __inner = {
            let n = match fbdev_info() {
                Some(info) => {
                    let map_len = info.map_len() as u64;
                    if offset >= map_len || buf.is_empty() {
                        0
                    } else {
                        let avail = (map_len - offset) as usize;
                        let n = avail.min(buf.len());
                        // SAFETY: identity-mapped; in-bounds by construction above.
                        // SAFETY: Valid memory or trusted environment
                        unsafe {
                            let dst = narf_memory::PhysAddr::new(info.phys + offset)
                                .kernel_mut_ptr::<u8>();
                            core::ptr::copy_nonoverlapping(buf.as_ptr(), dst, n);
                        }
                        fbdev_flush();
                        n
                    }
                }
                None => 0,
            };
            Box::pin(async move { Ok(n) })
        };
        narf_filesystem::ioctl_domain::scope_future(narf_lib::id::DomainId::DRIVER_2, __inner)
    }

    fn stat(&self) -> Stat {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Stat {
            size: fbdev_info().map(|i| i.map_len() as u64).unwrap_or(0),
            blocks: 0,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o660,
            },
            mtime_cycles: 0,
        }
    }

    /// `st_rdev` = FB_MAJOR(29):minor(0). dev_t = (major<<8)|minor. A 0 rdev
    /// (the default) makes udev/sd_device devnum lookups and any consumer that
    /// matches `st_rdev` (fbset, plymouth, some compositors) fail to identify
    /// the node. Linux: `include/uapi/linux/major.h` FB_MAJOR = 29.
    fn rdev(&self) -> u64 {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        29u64 << 8 // FB_MAJOR(29):minor(0)
    }

    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let info = fbdev_info().ok_or(FsError::Unsupported)?;
        let map_len = info.map_len();
        let end = (offset as usize)
            .checked_add(len)
            .ok_or(FsError::InvalidData)?;
        if end > map_len {
            return Err(FsError::Unsupported);
        }
        let pages = len / 4096;
        let mut frames = Vec::with_capacity(pages);
        for i in 0..pages {
            frames.push(info.phys + offset + (i as u64) * 4096);
        }
        narf_filesystem::ioctl_domain::shared_vec(narf_lib::id::DomainId::DRIVER_2, frames)
    }

    fn mmap_backing(
        &self,
        offset: u64,
        len: usize,
    ) -> Result<narf_filesystem::MmapBacking, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        Ok(narf_filesystem::MmapBacking {
            frames: self.mmap_frames(offset, len)?,
            lifetime: None,
            // Match a device framebuffer's kernel WC mapping. The memory
            // owner clamps RAM-backed scanouts to WB per physical leaf.
            memory_type: narf_memory::MemoryType::WriteCombining,
        })
    }

    fn ioctl_domain(&self) -> narf_lib::id::DomainId {
        narf_lib::id::DomainId::DRIVER_2
    }
    fn ioctl(&self, cmd: u32, arg: usize) -> Result<u64, FsError> {
        let info = match fbdev_info() {
            Some(i) => i,
            None => return Err(FsError::Unsupported),
        };

        match cmd {
            FBIOGET_VSCREENINFO => {
                let v = WireVarScreenInfo {
                    xres: info.width,
                    yres: info.height,
                    xres_virtual: info.width,
                    yres_virtual: info.height,
                    bits_per_pixel: info.bpp,
                    // XRGB8888: red[16:8], green[8:8], blue[0:8], transp[24:8]
                    red: WireBitfield {
                        offset: 16,
                        length: 8,
                        msb_right: 0,
                    },
                    green: WireBitfield {
                        offset: 8,
                        length: 8,
                        msb_right: 0,
                    },
                    blue: WireBitfield {
                        offset: 0,
                        length: 8,
                        msb_right: 0,
                    },
                    transp: WireBitfield {
                        offset: 24,
                        length: 8,
                        msb_right: 0,
                    },
                    ..WireVarScreenInfo::default()
                };
                // SAFETY: `arg` is the user `struct fb_var_screeninfo *` that
                // the ioctl syscall path passed through without inspecting;
                // write_user range-checks it and survives a fault on it.
                // SAFETY: Valid memory or trusted environment
                unsafe { write_user(arg, v)? };
                Ok(0)
            }
            FBIOPUT_VSCREENINFO => {
                // Accept and ignore — callers (SDL2, fbset) may attempt to set
                // xoffset/yoffset for panning; we don't support that but tolerate
                // the call so startup doesn't fail.
                // SAFETY: `arg` is the user `struct fb_var_screeninfo *` passed
                // through by the ioctl syscall path; `read_user` checks the
                // range and survives a fault, so a bad pointer returns Err.
                let _: WireVarScreenInfo = unsafe { read_user(arg)? };
                Ok(0)
            }
            FBIOGET_FSCREENINFO => {
                let mut id = [0u8; 16];
                let name = b"NARF fb0";
                let copy_len = name.len().min(15);
                id[..copy_len].copy_from_slice(&name[..copy_len]);

                let f = WireFixScreenInfo {
                    id,
                    smem_start: info.phys,
                    smem_len: info.map_len() as u32,
                    fb_type: 0, // FB_TYPE_PACKED_PIXELS
                    type_aux: 0,
                    visual: 2, // FB_VISUAL_TRUECOLOR
                    xpanstep: 0,
                    ypanstep: 0,
                    ywrapstep: 0,
                    _pad0: 0,
                    line_length: info.stride_bytes,
                    _pad1: 0,
                    mmio_start: 0,
                    mmio_len: 0,
                    accel: 0, // FB_ACCEL_NONE
                    capabilities: 0,
                    reserved: [0; 2],
                    _pad2: 0,
                };
                // SAFETY: `arg` is the user `struct fb_fix_screeninfo *`.
                // SAFETY: Valid memory or trusted environment
                unsafe { write_user(arg, f)? };
                Ok(0)
            }
            FBIOPAN_DISPLAY => {
                // Single-buffer; no virtual scrolling. Accept and ignore.
                // SAFETY: `arg` is the user `struct fb_var_screeninfo *` passed
                // through by the ioctl syscall path; `read_user` checks the
                // range and survives a fault, so a bad pointer returns Err.
                let _: WireVarScreenInfo = unsafe { read_user(arg)? };
                Ok(0)
            }
            FBIOBLANK => {
                // fb_chrdev.c::do_fb_ioctl refuses a level above
                // FB_BLANK_POWERDOWN before fb_blank runs.
                let on = blank_dpms_on(arg)?;
                // drm_fb_helper_blank → drm_client_modeset_dpms: the Intel
                // console's crtc goes off or on. It returns 0 whatever the
                // commit did; the other scanouts keep the no-op.
                #[cfg(feature = "intel")]
                narf_drivers_gpu::intel_gpu::fbdev_dpms(on);
                // The AMD console's panel backlight goes off or on
                // through the eDP sequencer (#1690): blank saves the
                // last programmed level and fades the PWM; unblank
                // relights at the saved level. Same return-0-whatever
                // contract as the Intel side; the CRTC / timing-blank
                // half has no AMD caller yet.
                #[cfg(feature = "amdgpu")]
                narf_drivers_gpu::amdgpu_panel_backlight::fbdev_dpms(on);
                #[cfg(not(any(feature = "intel", feature = "amdgpu")))]
                let _ = on;
                Ok(0)
            }
            _ => Err(FsError::Unsupported),
        }
    }
}
