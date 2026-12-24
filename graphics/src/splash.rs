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
//!          | NARF v7.0.0 07dfeedf1234 (x86_64)    16 cpus  ... |  title bar
//!   y=24   +===================================================+  accent rule
//!   y=34   [sloth][sloth][sloth] ...  one 80x41 tile per CPU
//!   y=83   boot log (FbConsole text region, scrolls)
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

use alloc::{format, string::String, vec::Vec};

use narf_lib::sync::IrqSafeSpinLock;

use crate::{
    console::{GLOBAL_FB_CONSOLE, TOP_BAND_PX},
    logo, Framebuffer, Pixel32,
};

#[derive(Copy, Clone, Debug)]
pub struct BootInfo<'a> {
    pub arch: &'a str,
    pub version: &'a str,
    /// Short git commit the kernel was built from, `None` when the build
    /// did not know it.
    pub commit: Option<&'a str>,
    pub cpu_count: u32,
    pub numa_nodes: u32,
    pub bound_drivers: u32,
    pub backend: &'a str, // "pks", "mte", "pcid", ...
    /// CPU name as the CPU reports it, empty when it reports none.
    pub cpu_model: &'a str,
    pub mem_bytes: u64,
    /// Drivers and boot steps that failed to start.
    pub problems: u32,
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
/// Ground of the problem count, white text on it: red text on the blue
/// bar would be close to unreadable.
pub(crate) const PROBLEM_BG: Pixel32 = Pixel32::rgb(0xC0, 0x20, 0x20);
/// Glyphs of space between two facts on the right of the title bar.
const FACT_GAP: u32 = 2;
/// Top of the per-CPU sloth tile row: 8px below the accent rule.
pub const TILE_ROW_TOP: u32 = TITLE_BAR_HEIGHT + ACCENT_HEIGHT + 8;
/// Bottom of the pinned header: the tile row plus an 8px gap. The boot
/// log scrolls from here down.
pub const HEADER_BOTTOM: u32 = TILE_ROW_TOP + logo::TILE_HEIGHT + 8;

/// What the pinned header shows, kept so a VT switch can repaint it
/// after another scanout owner (a desktop compositor) drew over it.
struct Header {
    left: String,
    /// The facts on the right, in the order they are shown.
    facts: Vec<Fact>,
    cpu_count: u32,
}

/// One at-a-glance fact on the right of the title bar.
struct Fact {
    text: String,
    /// On a screen too narrow for every fact, the lowest `keep` goes first.
    keep: u8,
    /// Drawn on [`PROBLEM_BG`].
    alert: bool,
}

static PINNED: IrqSafeSpinLock<Option<Header>> = IrqSafeSpinLock::new(None);

fn header_for(info: &BootInfo<'_>) -> Header {
    let nodes = if info.numa_nodes == 1 {
        "node"
    } else {
        "nodes"
    };
    let mut facts = Vec::new();
    let mut add = |keep, alert, text: String| {
        if !text.is_empty() {
            facts.push(Fact { text, keep, alert });
        }
    };
    add(0, false, short_cpu_model(info.cpu_model));
    add(5, false, format!("{} cpus", info.cpu_count));
    add(4, false, format_mem(info.mem_bytes));
    add(2, false, format!("{} numa {}", info.numa_nodes, nodes));
    add(3, false, format!("{} drivers", info.bound_drivers));
    add(1, false, format!("enforcer {}", info.backend));
    match info.problems {
        0 => {}
        1 => add(6, true, String::from("1 problem")),
        n => add(6, true, format!("{} problems", n)),
    }
    Header {
        left: match info.commit {
            Some(commit) => format!("NARF v{} {} ({})", info.version, commit, info.arch),
            None => format!("NARF v{} ({})", info.version, info.arch),
        },
        facts,
        cpu_count: info.cpu_count,
    }
}

/// Memory size with one decimal: GiB, or MiB below 1 GiB.
pub(crate) fn format_mem(bytes: u64) -> String {
    let mib = bytes >> 20;
    if mib < 1024 {
        format!("{} MiB", mib)
    } else {
        format!("{}.{} GiB", mib / 1024, mib % 1024 * 10 / 1024)
    }
}

/// The name a CPU reports, without the parts that do not tell one model
/// from another: `(R)` and `(TM)`, the graphics it comes with, the clock,
/// and the core count, which the bar shows anyway.
pub(crate) fn short_cpu_model(brand: &str) -> String {
    let mut name = brand;
    for tail in [" w/ ", " with ", " @ "] {
        name = name.split(tail).next().unwrap_or(name);
    }
    let mut name = String::from(name);
    for mark in ["(R)", "(r)", "(TM)", "(tm)"] {
        name = name.replace(mark, "");
    }
    let mut words: Vec<&str> = name.split_whitespace().collect();
    while words
        .last()
        .is_some_and(|w| matches!(*w, "CPU" | "Processor") || w.ends_with("-Core"))
    {
        words.pop();
    }
    words.join(" ")
}

/// Paint the title bar, accent rule and sloth row into `fb`'s top
/// `HEADER_BOTTOM` pixels. The left of the title names the kernel and
/// the commit it was built from; the right carries the at-a-glance facts,
/// the least important of which are dropped, one by one, where they would
/// run into the left on a narrow screen.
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
    fb.draw_string_8x8(
        TITLE_MARGIN,
        TITLE_TEXT_Y,
        &h.left,
        TITLE_BAR_FG,
        TITLE_BAR_BG,
    );
    paint_facts(fb, h, height);
    // One sloth per CPU, Tux-style, under the title bar.
    if height >= HEADER_BOTTOM {
        logo::draw_cpu_tiles(fb, h.cpu_count, TILE_ROW_TOP);
    }
}

/// Draw the facts that fit, right-aligned in the title bar.
fn paint_facts(fb: &mut Framebuffer, h: &Header, height: u32) {
    // Keep at least two glyphs of space between the halves.
    let left_end = TITLE_MARGIN + h.left.len() as u32 * 8 + 16;
    let text_end = fb.width.saturating_sub(TITLE_MARGIN);
    let width = |f: &Fact| (f.text.len() as u32 + FACT_GAP) * 8;
    // Drop the lowest `keep` until the rest fits.
    let mut min_keep = 0;
    let mut x = loop {
        let shown = h.facts.iter().filter(|f| f.keep >= min_keep);
        let total: u32 = shown.map(width).sum();
        if total == 0 {
            return;
        }
        // The last fact needs no gap after it.
        let row = total - FACT_GAP * 8;
        if left_end + row <= text_end {
            break text_end - row;
        }
        min_keep += 1;
    };
    for f in h.facts.iter().filter(|f| f.keep >= min_keep) {
        let bg = if f.alert { PROBLEM_BG } else { TITLE_BAR_BG };
        if f.alert {
            // One glyph of colour either side of the text.
            fb.fill_rect(
                x - 8,
                0,
                f.text.len() as u32 * 8 + 16,
                TITLE_BAR_HEIGHT.min(height),
                bg,
            );
        }
        fb.draw_string_8x8(x, TITLE_TEXT_Y, &f.text, TITLE_BAR_FG, bg);
        x += width(f);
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
