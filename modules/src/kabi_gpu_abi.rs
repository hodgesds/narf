// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! GPU-class module datapath ABI: the flat, versioned constants shared by
//! the kernel side (`kabi_gpu`) and a loadable GPU driver (intel, amdgpu,
//! nvidia, bochs). Design record: `modules/DATAPATH_ABI_DESIGN.md`
//! ("GPU-class datapath"), issue #1027.
//!
//! This module is pure constants + validation so both sides of the module
//! boundary (and host tests) agree byte-for-byte. No `repr(Rust)` type
//! crosses the boundary: exports take flat scalars, the callback is a
//! single op-dispatch `extern "C"` function, mirroring the accel job ABI.

/// ABI version a module passes to `narf_gpu_register`. Bump on any
/// incompatible change to the constants or signatures in this file.
/// v2 (#3976, amdgpu first customer): scanout publish may name a
/// framebuffer DMA handle (`narf_gpu_scanout_publish_fb`) and the
/// submission record (`narf_gpu_submit`) is defined. v1 geometry
/// publish is unchanged.
pub const VERSION: u32 = 2;

/// Capability bits a module declares at registration. Declaring a bit is a
/// claim the driver can service that surface; the kernel never grants a
/// surface the module did not declare, and a declared surface with no
/// kernel host installed still fails honestly (`-ENODEV`) rather than
/// pretending to work.
pub mod caps {
    /// Driver can publish a scanout framebuffer for console/modeset
    /// handoff (`narf_gpu_scanout_publish`).
    pub const SCANOUT: u32 = 1 << 0;
    /// Driver accepts command submission: it may report submitted
    /// work through `narf_gpu_submit` and receives `op::SUBMIT`
    /// upcalls. The record is (bytes, sequence) over a DMA ring the
    /// module owns through the generic DMA exports; the kernel
    /// fences generation and monotonic sequence, it does not parse
    /// vendor command buffers.
    pub const SUBMIT: u32 = 1 << 1;
    /// Every bit this ABI version defines.
    pub const KNOWN: u32 = SCANOUT | SUBMIT;
}

/// Callback operation codes. The callback signature is
/// `extern "C" fn(dev_token: u64, generation: u64, op: u32, arg: u64) -> i32`.
/// `generation` is the bind generation stamped by `narf_gpu_register`; a
/// module must ignore (return `-ESTALE`) any upcall whose generation is
/// not its current bind, exactly as the kernel fences its own handles.
pub mod op {
    /// Stop DMA and submission and release scanout before the device
    /// context or module text goes away (remove/unload path). Return 0
    /// once quiesced.
    pub const QUIESCE: u32 = 1;
    /// A submission was recorded for this bind; `arg` is the
    /// sequence number. The module rings its doorbell / schedules
    /// the work; returning 0 acknowledges.
    pub const SUBMIT: u32 = 2;
}

/// PCI base class for display controllers. Linux `PCI_BASE_CLASS_DISPLAY`
/// (`include/linux/pci_ids.h`) is `0x03`; subclasses include VGA (`0x00`),
/// XGA (`0x01`), 3D (`0x02`, some headless GPUs) and other display
/// (`0x80`). `class` here is the 24-bit PCI class code as the bus reports
/// it (`base << 16 | subclass << 8 | prog_if`).
pub const PCI_BASE_CLASS_DISPLAY: u32 = 0x03;

/// Whether a 24-bit PCI class code names a display controller a GPU-class
/// module may bind. The HDMI/DP audio function on the same card is class
/// `0x040300` and is refused, as are bridge/other functions.
pub fn is_display_class(class: u32) -> bool {
    class >> 16 == PCI_BASE_CLASS_DISPLAY
}

/// Scanout pixel formats. Values are Linux DRM fourccs
/// (`include/uapi/drm/drm_fourcc.h`): `DRM_FORMAT_XRGB8888` is `'XR24'`,
/// `DRM_FORMAT_ARGB8888` is `'AR24'`, little-endian packed. These match
/// the built-in DRM core's `Xrgb8888 = 0x3432_5258`.
pub mod fourcc {
    pub const XRGB8888: u32 = 0x3432_5258; // "XR24"
    pub const ARGB8888: u32 = 0x3432_5241; // "AR24"
}

/// Bytes per pixel for a supported scanout format, if supported.
pub fn bytes_per_pixel(format: u32) -> Option<u32> {
    match format {
        fourcc::XRGB8888 | fourcc::ARGB8888 => Some(4),
        _ => None,
    }
}

/// A scanout framebuffer geometry a module publishes for console/modeset
/// handoff. The framebuffer memory itself stays module-owned (allocated
/// through the generic DMA exports); this descriptor only names its
/// shape. Ownership follows framebuffer registration, per the #1027
/// design comment (Linux `register_framebuffer`/`fbcon` rule): publish
/// takes the console, unpublish/retire falls back to the boot fb.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScanoutDesc {
    pub width: u32,
    pub height: u32,
    /// Bytes per scanline; must cover `width * bytes_per_pixel(format)`.
    pub stride: u32,
    pub format: u32,
    /// Framebuffer memory: a generic DMA handle
    /// (`narf_dma_alloc_mapped`) plus offset, or 0 for the v1
    /// geometry-only publish (no console takeover). Ownership
    /// follows framebuffer registration: publish with a handle
    /// registers the fb, unpublish/retire withdraws it and the
    /// console falls back to the boot fb.
    pub fb_dma: u64,
    pub fb_offset: u64,
}

/// Upper bound on one scanout dimension. NARF-chosen sanity bound (no
/// shipping panel or virtual display approaches it); it exists so a
/// corrupt descriptor cannot make the console walker trust absurd
/// geometry, not as a hardware claim.
pub const MAX_SCANOUT_DIM: u32 = 16_384;

impl ScanoutDesc {
    /// Validate geometry. Returns `Err(-EINVAL)` for anything the console
    /// could not safely walk.
    pub fn validate(&self) -> Result<(), i32> {
        let bpp = bytes_per_pixel(self.format).ok_or(-22)?;
        if self.width == 0
            || self.height == 0
            || self.width > MAX_SCANOUT_DIM
            || self.height > MAX_SCANOUT_DIM
        {
            return Err(-22);
        }
        let min_stride = self.width.checked_mul(bpp).ok_or(-22)?;
        if self.stride < min_stride {
            return Err(-22);
        }
        // Total framebuffer size must not overflow the address math the
        // console side will do with it.
        if (self.stride as u64)
            .checked_mul(self.height as u64)
            .is_none()
        {
            return Err(-22);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_class_accepts_gpu_subclasses_only() {
        assert!(is_display_class(0x030000)); // VGA
        assert!(is_display_class(0x030200)); // 3D
        assert!(is_display_class(0x038000)); // other display
        assert!(!is_display_class(0x040300)); // GPU HDMI audio
        assert!(!is_display_class(0x020000)); // ethernet
        assert!(!is_display_class(0x120000)); // accel/NPU
    }

    #[test]
    fn scanout_validation() {
        let ok = ScanoutDesc {
            width: 1920,
            height: 1080,
            stride: 1920 * 4,
            format: fourcc::XRGB8888,
            fb_dma: 0,
            fb_offset: 0,
        };
        assert_eq!(ok.validate(), Ok(()));
        // Padded stride is fine; short stride is not.
        assert_eq!(ScanoutDesc { stride: 8192, ..ok }.validate(), Ok(()));
        assert_eq!(
            ScanoutDesc {
                stride: 1920 * 4 - 4,
                ..ok
            }
            .validate(),
            Err(-22)
        );
        assert_eq!(ScanoutDesc { width: 0, ..ok }.validate(), Err(-22));
        assert_eq!(
            ScanoutDesc {
                width: MAX_SCANOUT_DIM + 1,
                stride: u32::MAX,
                ..ok
            }
            .validate(),
            Err(-22)
        );
        assert_eq!(ScanoutDesc { format: 0, ..ok }.validate(), Err(-22));
    }
}
