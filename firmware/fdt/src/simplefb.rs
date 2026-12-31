// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The `simple-framebuffer` devicetree node (#3681, #5683).
//!
//! Firmware that has already set up a display (U-Boot, EDK2 in DT
//! mode, the Pi firmware with `disable_fw_kms_setup` shapes, a
//! phone bootloader that patches the node in at runtime) can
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
//! The node is firmware's word, not proof: on a bootloader that
//! patches it in (the Pixel 7 programme's ABL case, #5676) its
//! contents are unverified on silicon until a boot proves them.
//! Selection therefore fails closed. [`simple_framebuffer`]
//! distinguishes three outcomes — no enabled node, a node the
//! generic scanout (fb console + simpledrm, both XRGB8888
//! writers) can present, and an enabled node it refuses — so a
//! consumer never falls back to allocating a second display over
//! a scanout firmware says it owns, and never registers geometry
//! it cannot trust. A refused node's stated window is still
//! reserved out of the allocator when its geometry is sound
//! ([`SimpleFbNode::reservation`]): firmware is scanning out of
//! it whether or not we can write its pixel format.

use crate::translate::walk_with_translation;
use crate::{compatible_matches, node_status, Reservation, Status};

/// The `compatible` string a simple-framebuffer node carries.
pub const SIMPLEFB_COMPATIBLE: &str = "simple-framebuffer";

/// Scanout limits of the generic console/simpledrm path, not of
/// the binding: a mode is published in `drm_mode_modeinfo`'s
/// 16-bit fields with a `width * height * 60 / 1000` kHz clock,
/// and the console's cell grid is bounded the same way. A node
/// past these is refused rather than truncated into a mode that
/// does not describe the panel (1080x2400 is well inside).
pub const MAX_WIDTH: u32 = 16_384;
pub const MAX_HEIGHT: u32 = 16_384;
pub const MAX_PIXELS: u64 = 1 << 26;
/// The largest stated `reg` window reserved for a refused node.
/// A framebuffer past this is firmware describing memory it did
/// not give us; reserving it could eat the machine's RAM.
pub const MAX_RESERVATION: u64 = 1 << 30;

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

/// Why an enabled node was refused as a scanout. The consumer
/// names it and registers nothing: no console, no simpledrm
/// card, and no fallback allocation over firmware's display.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SimpleFbRefusal {
    /// An enabled node missing `reg`/`width`/`height`/`stride`/
    /// `format`, or whose `reg` does not translate. Firmware
    /// claimed a display it did not describe.
    Incomplete,
    /// A format the XRGB8888 writers cannot present (including
    /// one outside the binding's table).
    UnpresentableFormat,
    /// Geometry the scanout cannot trust: zero or oversized
    /// dimensions, a stride that is not a whole number of pixels
    /// or does not cover a row, a base misaligned for the pixel
    /// size, or a `reg` window that does not cover
    /// `stride * height` without wrapping.
    BadGeometry,
    /// The window partially overlaps a `/reserved-memory` range
    /// or the initrd: it straddles a carve-out boundary, which
    /// is a patched-in node describing memory it does not own.
    /// Wholly inside a reserved range is the normal carve-out
    /// shape and is accepted; wholly outside is a plain RAM or
    /// aperture framebuffer and is accepted.
    OverlapsCarveout,
}

/// What the tree says about a firmware framebuffer.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SimpleFbSelection {
    /// No enabled `simple-framebuffer` node. A consumer may use
    /// another display source (the Pi mailbox).
    Absent,
    /// The first enabled node the generic scanout can present.
    Valid(SimpleFbNode),
    /// Enabled node(s) exist and none can be presented. The
    /// first refusal, with its node when one was decoded.
    /// Fail closed: firmware owns a display we cannot use.
    Refused {
        node: Option<SimpleFbNode>,
        reason: SimpleFbRefusal,
    },
}

impl SimpleFbNode {
    /// Structural geometry, whatever the format: dimensions the
    /// scanout can publish, a whole-pixel stride covering one
    /// row, a pixel-aligned base, and a `reg` window covering
    /// `stride * height` (Linux simplefb checks the resource
    /// size against the mode the same way). A node failing this
    /// is firmware describing memory it did not give us;
    /// registering it would draw into whatever follows, and a
    /// stride that is not a whole number of pixels would shear
    /// every row after the first.
    pub fn geometry_valid(&self) -> bool {
        let bpp = u64::from(self.format.bpp());
        if self.base == 0
            || bpp == 0
            || !(1..=MAX_WIDTH).contains(&self.width)
            || !(1..=MAX_HEIGHT).contains(&self.height)
            || u64::from(self.width) * u64::from(self.height) > MAX_PIXELS
        {
            return false;
        }
        let bytes = bpp / 8;
        let row = u64::from(self.width) * bytes;
        // Padding past a row is stride alignment (a page at
        // most on real firmware); a stride far past the row is
        // a mispatched geometry, and it inflates the window
        // the allocator must keep out of.
        self.base % bytes == 0
            && u64::from(self.stride) % bytes == 0
            && u64::from(self.stride) >= row
            && u64::from(self.stride) <= row + 4096
            && self.base.checked_add(self.size).is_some()
            && u64::from(self.stride)
                .checked_mul(u64::from(self.height))
                .is_some_and(|need| need <= self.size)
    }

    /// Whether the generic scanout can present this node:
    /// sound geometry in a format its writers write.
    pub fn presentable(&self) -> Result<(), SimpleFbRefusal> {
        if !self.geometry_valid() {
            return Err(SimpleFbRefusal::BadGeometry);
        }
        if !self.format.presentable() {
            return Err(SimpleFbRefusal::UnpresentableFormat);
        }
        Ok(())
    }

    /// The window to keep out of the page allocator, when the
    /// geometry is sound and the stated size is sane. This is
    /// the whole `reg` window, not just `stride * height`:
    /// firmware may scan out of the padding, and a later native
    /// driver (DECON) inherits the carve-out whole.
    pub fn reservation(&self) -> Option<Reservation> {
        (self.geometry_valid() && self.size <= MAX_RESERVATION).then_some(Reservation {
            addr: self.base,
            size: self.size,
        })
    }

    /// `[base, base + size)`; `geometry_valid` has checked the
    /// addition does not wrap.
    fn range(&self) -> (u64, u64) {
        (self.base, self.base.saturating_add(self.size))
    }
}

/// Whether `[start, end)` partially overlaps `[other, other_end)`:
/// they intersect, but neither contains the other. A framebuffer
/// wholly inside a reserved carve-out (or wholly containing a
/// smaller reservation firmware nested in it) is a described
/// shape; a straddle is not.
fn straddles(start: u64, end: u64, other: u64, other_end: u64) -> bool {
    let intersects = start < other_end && other < end;
    let contained = other <= start && end <= other_end;
    let contains = start <= other && other_end <= end;
    intersects && !contained && !contains
}

/// Whether `node` straddles any `/reserved-memory` range or the
/// initrd named in `/chosen`.
fn overlaps_carveout(blob: &[u8], node: &SimpleFbNode) -> bool {
    let (start, end) = node.range();
    if let Some(initrd) = crate::chosen_initrd_range(blob) {
        if straddles(
            start,
            end,
            initrd.addr,
            initrd.addr.saturating_add(initrd.size),
        ) {
            return true;
        }
    }
    let mut found = false;
    walk_with_translation(blob, |path, props, cells, tr| {
        if found || path.depth() != 2 || path.segment(0) != Some("reserved-memory") {
            return;
        }
        if node_status(props) != Status::Okay {
            return;
        }
        for (name, value) in props {
            if name != "reg" {
                continue;
            }
            // Every entry of a multi-range reservation, not just
            // the first: a straddle of any one refuses.
            let mut index = 0;
            while let Some((addr, size)) = tr.translate_reg(cells, value, index) {
                if size != 0 && straddles(start, end, addr, addr.saturating_add(size)) {
                    found = true;
                    return;
                }
                index += 1;
            }
        }
    });
    found
}

/// Select the firmware framebuffer from the tree. Disabled
/// nodes are skipped (firmware parks the node with
/// `status = "disabled"` when it did not set a display up).
/// Enabled nodes are considered in tree order: the first one
/// the generic scanout can present wins; if enabled nodes exist
/// and none can be presented, the first refusal is reported so
/// the consumer fails closed instead of allocating a second
/// display over firmware's.
pub fn simple_framebuffer(blob: &[u8]) -> SimpleFbSelection {
    let mut first_refusal: Option<(Option<SimpleFbNode>, SimpleFbRefusal)> = None;
    let mut valid = None;
    walk_with_translation(blob, |_, props, cells, tr| {
        if valid.is_some() || node_status(props) != Status::Okay {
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
        if !compatible {
            return;
        }
        let decoded = (|| {
            let reg = reg?;
            let width = crate::prop_u32(props, "width")?;
            let height = crate::prop_u32(props, "height")?;
            let stride = crate::prop_u32(props, "stride")?;
            let format = crate::prop_str(props, "format")?;
            let (base, size) = tr.translate_reg(cells, reg, 0)?;
            Some(SimpleFbNode {
                base,
                size,
                width,
                height,
                stride,
                format: SimpleFbFormat::parse(format),
            })
        })();
        let Some(node) = decoded else {
            first_refusal.get_or_insert((None, SimpleFbRefusal::Incomplete));
            return;
        };
        match node.presentable() {
            Ok(()) => valid = Some(node),
            Err(reason) => {
                first_refusal.get_or_insert((Some(node), reason));
            }
        }
    });
    if let Some(node) = valid {
        if overlaps_carveout(blob, &node) {
            return SimpleFbSelection::Refused {
                node: Some(node),
                reason: SimpleFbRefusal::OverlapsCarveout,
            };
        }
        return SimpleFbSelection::Valid(node);
    }
    match first_refusal {
        Some((node, reason)) => SimpleFbSelection::Refused { node, reason },
        None => SimpleFbSelection::Absent,
    }
}

/// The framebuffer to present, or `None` when the tree has no
/// enabled node the generic scanout can present (absent or
/// refused alike). Consumers that must tell those apart — any
/// consumer with a fallback display source — use
/// [`simple_framebuffer`] and fail closed on `Refused`.
pub fn simple_framebuffer_node(blob: &[u8]) -> Option<SimpleFbNode> {
    match simple_framebuffer(blob) {
        SimpleFbSelection::Valid(node) => Some(node),
        _ => None,
    }
}

/// The allocator reservation for the tree's firmware
/// framebuffer, presentable or not: firmware scans out of the
/// window either way, so the page allocator must never hand it
/// out. `None` when there is no enabled node with sound
/// geometry and a sane stated size.
pub fn simple_framebuffer_reservation(blob: &[u8]) -> Option<Reservation> {
    match simple_framebuffer(blob) {
        SimpleFbSelection::Valid(node) => node.reservation(),
        SimpleFbSelection::Refused { node, .. } => node.and_then(|n| n.reservation()),
        SimpleFbSelection::Absent => None,
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "simplefb_tests.rs"]
mod tests;
