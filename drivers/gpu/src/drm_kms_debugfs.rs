// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! KMS object dumps for `/sys/kernel/debug/dri/<dev>/`, in the text Linux
//! 7.4-rc6 prints:
//!
//! - `framebuffer` — `drm_framebuffer.c::drm_framebuffer_info`: every
//!   framebuffer of the card with `drm_framebuffer_print_info`'s fields and,
//!   per plane, the GEM object it reads (`drm_gem.c::drm_gem_print_info`).
//!
//! NARF's reference counts are its real holders. A framebuffer's
//! `refcount` is what Linux's kref counts in the steady state: the
//! reference of the file whose fb list holds it (or of the fbdev client,
//! for the console framebuffer), plus one per plane scanning it out. A GEM
//! object's is the count of its owners: the `Arc` holders of an amdgpu or
//! Intel buffer object, the backing reference count of a card-table dumb
//! buffer or PRIME import.

extern crate alloc;

use alloc::string::String;
use core::fmt::Write as _;

use narf_lib::sync::IrqSafeSpinLock;

use crate::drm::card::{Card, Framebuffer, PixelFormat, CLOSED_FB_OWNER};

/// `drm_printf_indent`: `indent` tabs, then the text.
fn indent(out: &mut String, level: usize) {
    for _ in 0..level {
        out.push('\t');
    }
}

/// `%p4cc` of a DRM fourcc (lib/vsprintf.c::fourcc_string, pixel-format
/// form): the four characters LSB first (non-printable as `.`), the
/// endianness, and the raw value — `XR24 little-endian (0x34325258)`.
pub fn p4cc(fourcc: u32) -> String {
    let mut s = String::new();
    let val = fourcc & !(1 << 31);
    for i in 0..4 {
        let c = (val >> (i * 8)) as u8;
        s.push(if c.is_ascii_graphic() || c == b' ' {
            c as char
        } else {
            '.'
        });
    }
    s.push_str(if fourcc & (1 << 31) != 0 {
        " big-endian"
    } else {
        " little-endian"
    });
    let _ = write!(s, " (0x{fourcc:08x})");
    s
}

/// A format's planes and its chroma subsampling (drm_format_info's
/// num_planes, hsub, vsub).
fn format_layout(format: PixelFormat) -> (usize, u32, u32) {
    match format {
        PixelFormat::Nv12 | PixelFormat::P010 => (2, 2, 2),
        _ => (1, 1, 1),
    }
}

/// What `drm_gem_print_info` prints of one object.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GemInfo {
    /// `obj->name`: the flink name, 0 when it has none.
    pub name: u32,
    /// The object's holders.
    pub refcount: usize,
    /// `drm_vma_node_start`: its fake mmap offset in pages (0 when it has
    /// none).
    pub start: u64,
    pub size: u64,
    /// `drm_gem_is_imported`.
    pub imported: bool,
}

/// The GEM object framebuffer `fb` reads, if it has one.
fn fb_object(card: &Card, fb: &Framebuffer) -> Option<GemInfo> {
    #[cfg(feature = "intel")]
    if let Some(intel) = &fb.intel {
        return Some(GemInfo {
            name: 0,
            refcount: narf_lib::tcb_arena::TcbArc::strong_count(&intel.object),
            start: intel.object.mmap_start() >> 12,
            size: intel.object.size(),
            imported: intel.object.is_imported(),
        });
    }
    #[cfg(feature = "amdgpu")]
    if let Some(bo) = &fb.bo {
        return Some(GemInfo {
            name: 0,
            refcount: narf_lib::tcb_arena::TcbArc::strong_count(&bo.object),
            // The handle's offset in the owning open's table
            // (amdgpu_gem's per-file mmap namespace).
            start: crate::amdgpu_gem::mmap_offset(fb.gem_handle) >> 12,
            size: bo.object.byte_len,
            imported: bo.object.is_foreign(),
        });
    }
    if fb.gem_handle == 0 {
        return None;
    }
    if let Some(backing) = card.dumb_backing(fb.gem_handle) {
        return Some(GemInfo {
            name: 0,
            refcount: backing.refcount as usize,
            start: backing.mmap_offset >> 12,
            size: backing.byte_len as u64,
            imported: false,
        });
    }
    card.virtgpu_imports
        .get(fb.gem_handle)
        .map(|entry| GemInfo {
            name: 0,
            refcount: entry.refcount as usize,
            start: 0,
            size: entry.resource.len() as u64,
            imported: true,
        })
}

/// The framebuffer's holders: its file's (or the fbdev client's) and each
/// plane showing it (drm_framebuffer_read_refcount).
pub fn fb_refcount(card: &Card, fb: &Framebuffer) -> usize {
    let listed =
        card.console_fb == Some(fb.id) || fb.owner().is_some_and(|owner| owner != CLOSED_FB_OWNER);
    let planes = card
        .crtcs
        .iter()
        .filter(|c| c.primary_fb == Some(fb.id))
        .count()
        + card
            .native_planes
            .iter()
            .filter(|p| p.primary_of.is_none() && p.fb_id == Some(fb.id))
            .count();
    usize::from(listed) + planes
}

/// `drm_gem_print_info` at `level`.
pub fn gem_print_info(out: &mut String, level: usize, obj: &GemInfo) {
    indent(out, level);
    let _ = writeln!(out, "name={}", obj.name);
    indent(out, level);
    let _ = writeln!(out, "refcount={}", obj.refcount);
    indent(out, level);
    let _ = writeln!(out, "start={:08x}", obj.start);
    indent(out, level);
    let _ = writeln!(out, "size={}", obj.size);
    indent(out, level);
    let _ = writeln!(out, "imported={}", if obj.imported { "yes" } else { "no" });
}

/// `drm_framebuffer_print_info` at `level`.
pub fn framebuffer_print_info(out: &mut String, level: usize, card: &Card, fb: &Framebuffer) {
    indent(out, level);
    let _ = writeln!(out, "allocated by = {}", fb.comm);
    indent(out, level);
    let _ = writeln!(out, "refcount={}", fb_refcount(card, fb));
    indent(out, level);
    let _ = writeln!(out, "format={}", p4cc(fb.format as u32));
    indent(out, level);
    let _ = writeln!(out, "modifier=0x{:x}", fb.modifier);
    indent(out, level);
    let _ = writeln!(out, "size={}x{}", fb.width, fb.height);
    indent(out, level);
    out.push_str("layers:\n");
    let (planes, hsub, vsub) = format_layout(fb.format);
    let obj = fb_object(card, fb);
    for i in 0..planes {
        // drm_format_info_plane_width/height: plane 0 whole, the rest
        // divided by the subsampling.
        let (w, h, pitch) = if i == 0 {
            (fb.width, fb.height, fb.pitch)
        } else {
            (fb.width / hsub, fb.height / vsub, fb.chroma_pitch)
        };
        indent(out, level + 1);
        let _ = writeln!(out, "size[{i}]={w}x{h}");
        indent(out, level + 1);
        let _ = writeln!(out, "pitch[{i}]={pitch}");
        indent(out, level + 1);
        let _ = writeln!(out, "offset[{i}]={}", fb.offsets[i]);
        indent(out, level + 1);
        // Every plane of a NARF framebuffer reads one object.
        let _ = writeln!(
            out,
            "obj[{i}]:{}",
            if obj.is_some() { "" } else { "(null)" }
        );
        if let Some(obj) = &obj {
            gem_print_info(out, level + 2, obj);
        }
    }
}

/// `dri/<dev>/framebuffer`: `framebuffer[<id>]:` and its info, per
/// framebuffer, newest first (`drm_framebuffer_init` adds each at the head
/// of the list `drm_for_each_fb` walks). The card is locked for one of them at a
/// time: the text of them all may be long, which cannot be allocated meanwhile.
pub fn framebuffer_text(card: &IrqSafeSpinLock<Card>) -> String {
    let mut out = String::new();
    let mut before = u32::MAX;
    loop {
        let mut text = String::new();
        {
            let card = card.lock();
            let Some(fb) = card.framebuffers.last_before(before) else {
                return out;
            };
            let _ = writeln!(text, "framebuffer[{}]:", fb.id);
            framebuffer_print_info(&mut text, 1, &card, fb);
            before = fb.id;
        }
        out.push_str(&text);
    }
}

#[cfg(any(test, feature = "kernel-test"))]
#[path = "drm_kms_debugfs_tests.rs"]
pub(crate) mod tests;
