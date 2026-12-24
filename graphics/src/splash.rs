// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! End-of-boot splash composer.
//!
//! Pins a header to the top of the global `FbConsole` and leaves the
//! boot log scrolling underneath it:
//!
//! ```text
//!   y=0    +---------------------------------------------------+
//!          | NARF v7.0.0 (x86_64)    16 cpus  2 nodes  ...     |  title bar
//!   y=24   +===================================================+  accent rule
//!   y=34   [sloth][sloth][sloth] ...  one 80x45 tile per CPU
//!   y=87   boot log (FbConsole text region, scrolls)
//!          ...
//!          status panel (narf-fb, bottom band kept free of text)
//! ```
//!
//! The header sits outside the console's text region
//! (`FbConsole::set_reserved`), so the console's own newlines, clears
//! and scrolls can never paint over the sloths. The log already on
//! screen is kept: rows that no longer fit fall off the top as if they
//! had scrolled.
//!
//! Everything drawn here is ASCII: the 8x8 font has no glyphs outside
//! it, so a multi-byte UTF-8 character renders as one solid block per
//! byte.
//!
//! Independent of the actual data sources — callers pass a
//! `BootInfo` snapshot they've already collected. This crate
//! doesn't depend on `narf-drivers` / `narf-acpi` / etc.

use alloc::{format, string::String};

use narf_lib::sync::IrqSafeSpinLock;

use crate::{
    console::{GLOBAL_FB_CONSOLE, TOP_BAND_PX},
    logo, Framebuffer, Pixel32,
};

#[derive(Copy, Clone, Debug)]
pub struct BootInfo<'a> {
    pub arch: &'a str,
    pub version: &'a str,
    pub cpu_count: u32,
    pub numa_nodes: u32,
    pub bound_drivers: u32,
    pub backend: &'a str, // "pks", "mte", "pcid", ...
}

const TITLE_BAR_HEIGHT: u32 = 24;
const TITLE_BAR_BG: Pixel32 = Pixel32::rgb(0x20, 0x40, 0x80);
const TITLE_BAR_FG: Pixel32 = Pixel32::WHITE;
const BODY_BG: Pixel32 = Pixel32::NARF_BG;
const ACCENT: Pixel32 = Pixel32::rgb(0x40, 0xC0, 0xFF);
const ACCENT_HEIGHT: u32 = 2;
/// Title text: one 8px glyph row, vertically centred in the bar, with
/// a one-glyph margin at either end.
const TITLE_TEXT_Y: u32 = (TITLE_BAR_HEIGHT - 8) / 2;
const TITLE_MARGIN: u32 = 8;
/// Top of the per-CPU sloth tile row: 8px below the accent rule.
pub const TILE_ROW_TOP: u32 = TITLE_BAR_HEIGHT + ACCENT_HEIGHT + 8;
/// Bottom of the pinned header: the tile row plus an 8px gap. The boot
/// log scrolls from here down.
pub const HEADER_BOTTOM: u32 = TILE_ROW_TOP + logo::TILE_HEIGHT + 8;

/// What the pinned header shows, kept so a VT switch can repaint it
/// after another scanout owner (a desktop compositor) drew over it.
struct Header {
    left: String,
    right: String,
    cpu_count: u32,
}

static PINNED: IrqSafeSpinLock<Option<Header>> = IrqSafeSpinLock::new(None);

fn header_for(info: &BootInfo<'_>) -> Header {
    let nodes = if info.numa_nodes == 1 {
        "node"
    } else {
        "nodes"
    };
    Header {
        left: format!("NARF v{} ({})", info.version, info.arch),
        right: format!(
            "{} cpus  {} numa {}  {} drivers  enforcer {}",
            info.cpu_count, info.numa_nodes, nodes, info.bound_drivers, info.backend
        ),
        cpu_count: info.cpu_count,
    }
}

/// Paint the title bar, accent rule and sloth row into `fb`'s top
/// `HEADER_BOTTOM` pixels. The left of the title names the kernel;
/// the right carries the at-a-glance facts, and is dropped when the
/// two would overlap on a narrow screen.
pub fn paint_header(fb: &mut Framebuffer, info: &BootInfo<'_>) {
    paint(fb, &header_for(info), HEADER_BOTTOM);
}

/// Paint `h` into the top `height` pixels: the full header when
/// `height` reaches `HEADER_BOTTOM`, the title bar alone otherwise.
fn paint(fb: &mut Framebuffer, h: &Header, height: u32) {
    let w = fb.width;
    let height = height.min(HEADER_BOTTOM);
    fb.fill_rect(0, 0, w, height, BODY_BG);
    fb.fill_rect(0, 0, w, TITLE_BAR_HEIGHT.min(height), TITLE_BAR_BG);
    if height >= TITLE_BAR_HEIGHT + ACCENT_HEIGHT {
        fb.fill_rect(0, TITLE_BAR_HEIGHT, w, ACCENT_HEIGHT, ACCENT);
    }
    let left_w = h.left.len() as u32 * 8;
    let right_w = h.right.len() as u32 * 8;
    fb.draw_string_8x8(
        TITLE_MARGIN,
        TITLE_TEXT_Y,
        &h.left,
        TITLE_BAR_FG,
        TITLE_BAR_BG,
    );
    // Keep at least two glyphs of space between the halves.
    if TITLE_MARGIN + left_w + 16 + right_w + TITLE_MARGIN <= w {
        fb.draw_string_8x8(
            w - TITLE_MARGIN - right_w,
            TITLE_TEXT_Y,
            &h.right,
            TITLE_BAR_FG,
            TITLE_BAR_BG,
        );
    }
    // One sloth per CPU, Tux-style, under the title bar.
    if height >= HEADER_BOTTOM {
        logo::draw_cpu_tiles(fb, h.cpu_count, TILE_ROW_TOP);
    }
}

/// Repaint the pinned header, if one was pinned, into the top
/// `height` pixels of `fb` (the installed console's header band).
/// Called by the VT-switch repaint alongside the text region.
pub(crate) fn repaint_pinned(fb: &mut Framebuffer, height: u32) {
    if let Some(h) = PINNED.lock().as_ref() {
        paint(fb, h, height);
    }
}

/// Pin the boot header on the global framebuffer console.
/// Returns true if a console was installed and the header painted.
pub fn render(info: &BootInfo<'_>) -> bool {
    let grid = {
        let mut g = GLOBAL_FB_CONSOLE.lock();
        let con = match g.as_mut() {
            Some(c) if c.painting() => c,
            _ => return false,
        };
        // Move the text region below the header first: the resize
        // repaints the text region, the header paint below covers
        // everything above it.
        let footer = con.footer_px();
        let grid = con.set_reserved(HEADER_BOTTOM.saturating_sub(TOP_BAND_PX), footer);
        // On a screen too short for the whole header `set_reserved`
        // clamps it: paint only what lies above the text region (the
        // title bar alone when the sloth row doesn't fit).
        let header_h = TOP_BAND_PX + con.header_px();
        let header = header_for(info);
        paint(con.fb_mut(), &header, header_h);
        *PINNED.lock() = Some(header);
        grid
    };
    narf_console::set_text_grid(grid.0, grid.1);
    true
}
