// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `simple-framebuffer` devicetree node (#3681).
//!
//! Firmware that has already set up a display (U-Boot, EDK2 in DT
//! mode, the Pi firmware with `disable_fw_kms_setup` shapes) can
//! describe the linear framebuffer it left scanning out as a
//! `compatible = "simple-framebuffer"` node — Linux's
//! `drivers/video/fbdev/simplefb.c` binding
//! (`Documentation/devicetree/bindings/display/simple-framebuffer.yaml`):
//! `reg` is the framebuffer memory, `width`/`height`/`stride`
//! its geometry in pixels/pixels/bytes, and `format` a string
//! naming the pixel layout. NARF allocated its Pi framebuffer
//! over the VideoCore mailbox instead and never read this node,
//! so a firmware-provided simplefb was invisible and the mailbox
//! allocation could fight the display firmware already owned.
//!
//! This parser reports the node truthfully, including formats
//! the generic scanout cannot present; the boot consumer
//! registers only the 32-bpp XRGB/ARGB layouts the console and
//! simpledrm actually write, and names any other format rather
//! than misinterpreting its pixels.

use crate::translate::walk_with_translation;
use crate::{compatible_matches, node_status, Status};

/// The `compatible` string a simple-framebuffer node carries.
pub const SIMPLEFB_COMPATIBLE: &str = "simple-framebuffer";

/// Pixel layouts the binding names (`simplefb_formats` in
/// Linux). `Unknown` keeps the node visible for diagnostics;
/// it is never registered as a scanout.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SimpleFbFormat {
    /// `x8r8g8b8` — DRM_FORMAT_XRGB8888.
    Xrgb8888,
    /// `a8r8g8b8` — DRM_FORMAT_ARGB8888.
    Argb8888,
    /// `x8b8g8r8` — DRM_FORMAT_XBGR8888.
    Xbgr8888,
    /// `a8b8g8r8` — DRM_FORMAT_ABGR8888.
    Abgr8888,
    /// `r8g8b8` — DRM_FORMAT_RGB888.
    Rgb888,
    /// `r5g6b5` — DRM_FORMAT_RGB565.
    Rgb565,
    /// A format string outside the binding's table.
    Unknown,
}

impl SimpleFbFormat {
    /// Parse the binding's `format` string.
    pub fn parse(name: &str) -> Self {
        match name {
            "x8r8g8b8" => Self::Xrgb8888,
            "a8r8g8b8" => Self::Argb8888,
            "x8b8g8r8" => Self::Xbgr8888,
            "a8b8g8r8" => Self::Abgr8888,
            "r8g8b8" => Self::Rgb888,
            "r5g6b5" => Self::Rgb565,
            _ => Self::Unknown,
        }
    }

    /// Bits per pixel; 0 for `Unknown`.
    pub fn bpp(self) -> u8 {
        match self {
            Self::Xrgb8888 | Self::Argb8888 | Self::Xbgr8888 | Self::Abgr8888 => 32,
            Self::Rgb888 => 24,
            Self::Rgb565 => 16,
            Self::Unknown => 0,
        }
    }

    /// Whether the generic scanout (console + simpledrm, both
    /// XRGB8888 writers) can present this layout without
    /// swapping channels. ARGB differs only in the unused byte.
    pub fn presentable(self) -> bool {
        matches!(self, Self::Xrgb8888 | Self::Argb8888)
    }
}

/// One enabled `simple-framebuffer` node, `reg` translated to a
/// CPU physical address through ancestor `ranges`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SimpleFbNode {
    /// CPU physical base of the framebuffer memory.
    pub base: u64,
    /// Size of the `reg` window, as the tree states it.
    pub size: u64,
    pub width: u32,
    pub height: u32,
    /// Bytes per scanline.
    pub stride: u32,
    pub format: SimpleFbFormat,
}

impl SimpleFbNode {
    /// Geometry the scanout can trust: nonzero dimensions, a
    /// stride covering one row at the format's bpp, and a `reg`
    /// window covering `stride * height` (Linux simplefb checks
    /// the resource size against the mode the same way). A node
    /// failing this is firmware describing memory it did not
    /// give us; registering it would draw into whatever follows.
    pub fn geometry_valid(&self) -> bool {
        let bpp = u64::from(self.format.bpp());
        if self.base == 0 || self.width == 0 || self.height == 0 || bpp == 0 {
            return false;
        }
        let row = u64::from(self.width) * bpp / 8;
        u64::from(self.stride) >= row
            && u64::from(self.stride)
                .checked_mul(u64::from(self.height))
                .is_some_and(|need| need <= self.size)
    }
}

/// The first enabled `simple-framebuffer` node in tree order,
/// or `None`. Disabled nodes are skipped (firmware parks the
/// node with `status = "disabled"` when it did not set a
/// display up); a node missing any of `reg`/`width`/`height`/
/// `stride`/`format` is not a framebuffer description and is
/// skipped the same way.
pub fn simple_framebuffer_node(blob: &[u8]) -> Option<SimpleFbNode> {
    let mut out = None;
    walk_with_translation(blob, |_, props, cells, tr| {
        if out.is_some() || node_status(props) != Status::Okay {
            return;
        }
        let mut compatible = false;
        let mut reg = None;
        for (name, value) in props {
            match name {
                "compatible" => compatible = compatible_matches(value, SIMPLEFB_COMPATIBLE),
                "reg" => reg = Some(value),
                _ => {}
            }
        }
        let width = crate::prop_u32(props, "width");
        let height = crate::prop_u32(props, "height");
        let stride = crate::prop_u32(props, "stride");
        let format = crate::prop_str(props, "format");
        if !compatible {
            return;
        }
        let (Some(reg), Some(width), Some(height), Some(stride), Some(format)) =
            (reg, width, height, stride, format)
        else {
            return;
        };
        let Some((base, size)) = tr.translate_reg(cells, reg, 0) else {
            return;
        };
        out = Some(SimpleFbNode {
            base,
            size,
            width,
            height,
            stride,
            format: SimpleFbFormat::parse(format),
        });
    });
    out
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "simplefb_tests.rs"]
mod tests;
