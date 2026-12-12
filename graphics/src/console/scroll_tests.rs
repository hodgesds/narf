// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const WIDTH: u32 = 16;
const HEIGHT: u32 = 56;
const STRIDE: u32 = 20;
const SENTINEL: u32 = 0x1234_5678;

fn console(pixels: &mut [u32], fg: Pixel32) -> FbConsole {
    assert_eq!(pixels.len(), (STRIDE * HEIGHT) as usize);
    // SAFETY: each test retains its backing pixels until the console drops.
    let fb = unsafe { Framebuffer::new(pixels.as_mut_ptr(), WIDTH, HEIGHT, STRIDE) };
    FbConsole::new(fb, fg, Pixel32::BLACK)
}

fn scroll_count(console: &mut FbConsole) -> usize {
    let mut count = 0;
    console.cur_col = 0;
    console.scroll_up_one_row_with(|fb, x, y, byte, fg, bg| {
        count += 1;
        FbConsole::paint_cell(fb, x, y, byte, fg, bg);
    });
    count
}

fn repaint_count(console: &mut FbConsole) -> usize {
    let mut count = 0;
    console.repaint_all_with(|fb, x, y, byte, fg, bg| {
        count += 1;
        FbConsole::paint_cell(fb, x, y, byte, fg, bg);
    });
    count
}

fn smoke_console_repaint_all_redraws_every_cell() -> TestResult {
    let mut pixels = vec![SENTINEL; (STRIDE * HEIGHT) as usize];
    let mut expected = pixels.clone();
    let mut actual = console(&mut pixels, Pixel32::WHITE);
    actual.write_bytes(b"AB\nCD\nEF");
    // The previous scanout owner overwrote the pixels: the text region no
    // longer matches the grid. A repaint must restore every cell from the
    // grid, including blank ones the scroll fast-path would skip, and
    // leave the cursor where it was.
    actual
        .fb_mut()
        .fill_rect(0, TOP_PX_OFFSET, WIDTH, 24, Pixel32::RED);
    let mut reference = console(&mut expected, Pixel32::WHITE);
    reference.write_bytes(b"AB\nCD\nEF");
    if repaint_count(&mut actual) != 6 || pixels != expected || actual.cursor() != (2, 2) {
        return TestResult::Fail("VT-switch repaint did not redraw every cell from the grid");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_repaint_all_redraws_every_cell
);

fn smoke_console_scroll_spares_unchanged_cells() -> TestResult {
    let mut pixels = vec![SENTINEL; (STRIDE * HEIGHT) as usize];
    let mut expected = pixels.clone();
    let mut actual = console(&mut pixels, Pixel32::WHITE);
    actual.write_bytes(b"AA\nAA\nAA");
    let mut reference = console(&mut expected, Pixel32::WHITE);
    reference.write_bytes(b"AA\nAA\n");
    // Only the occupied bottom row changes; old full-screen scrolling
    // repainted all six cells. Compare pixels, including stride padding
    // and the reserved beacon band, against a non-scrolling reference.
    if scroll_count(&mut actual) != 2 || pixels != expected || actual.cursor() != (0, 2) {
        return TestResult::Fail("scroll repainted unchanged cells or changed visible text");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_scroll_spares_unchanged_cells
);

fn smoke_console_scroll_moves_different_rows() -> TestResult {
    let mut pixels = vec![SENTINEL; (STRIDE * HEIGHT) as usize];
    let mut expected = pixels.clone();
    let mut actual = console(&mut pixels, Pixel32::WHITE);
    actual.write_bytes(b"AB\nCD\nEF");
    let mut reference = console(&mut expected, Pixel32::WHITE);
    reference.write_bytes(b"CD\nEF\n");
    actual.write_byte(b'\n');
    if pixels != expected || actual.cursor() != (0, 2) {
        return TestResult::Fail("changed rows did not move correctly");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_scroll_moves_different_rows
);

fn smoke_console_scroll_repaints_palette_and_external_drawing() -> TestResult {
    for external in [false, true] {
        let mut pixels = vec![SENTINEL; (STRIDE * HEIGHT) as usize];
        let mut expected = pixels.clone();
        let mut actual = console(&mut pixels, Pixel32::WHITE);
        actual.write_bytes(b"AA\nAA\nAA");
        let fg = if external {
            actual
                .fb_mut()
                .fill_rect(0, TOP_PX_OFFSET, WIDTH, 24, Pixel32::RED);
            Pixel32::WHITE
        } else {
            actual.fg = Pixel32::RED;
            Pixel32::RED
        };
        let mut reference = console(&mut expected, fg);
        reference.write_bytes(b"AA\nAA\n");
        if scroll_count(&mut actual) != 6 || pixels != expected {
            return TestResult::Fail("scroll reused cells after palette or external pixel changes");
        }
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_scroll_repaints_palette_and_external_drawing
);

fn smoke_console_scroll_repaints_temporary_palette() -> TestResult {
    let mut pixels = vec![SENTINEL; (STRIDE * HEIGHT) as usize];
    let mut expected = pixels.clone();
    let mut actual = console(&mut pixels, Pixel32::WHITE);
    actual.write_bytes(b"AA\nAA\nAA");
    actual.home();
    actual.fg = Pixel32::RED;
    actual.write_bytes(b"AA");
    actual.fg = Pixel32::WHITE;
    let mut reference = console(&mut expected, Pixel32::WHITE);
    reference.write_bytes(b"AA\nAA\n");
    if scroll_count(&mut actual) != 6 || pixels != expected {
        return TestResult::Fail("temporary palette left stale colours after scroll");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_scroll_repaints_temporary_palette
);

fn smoke_console_set_reserved_keeps_newest_rows() -> TestResult {
    let mut pixels = vec![SENTINEL; (STRIDE * HEIGHT) as usize];
    let mut con = console(&mut pixels, Pixel32::WHITE);
    con.write_bytes(b"AB\nCD\nEF");
    // 3 rows -> 2: the oldest row falls off the top, the cursor stays
    // at the end of the newest text, one row lower down the screen.
    if con.set_reserved(GLYPH_H, 0) != (2, 2) {
        return TestResult::Fail("header did not shrink the grid to 2 rows");
    }
    if &con.chars[..4] != b"CDEF" || con.cursor() != (2, 1) {
        return TestResult::Fail("resize did not keep the newest rows");
    }
    // The first text row now starts below the pinned header.
    let mut reference = vec![SENTINEL; (STRIDE * HEIGHT) as usize];
    // SAFETY: the reference buffer outlives the framebuffer.
    let mut fb = unsafe { Framebuffer::new(reference.as_mut_ptr(), WIDTH, HEIGHT, STRIDE) };
    fb.draw_glyph_8x8(
        0,
        TOP_PX_OFFSET + GLYPH_H,
        &font8x8::lookup(b'C'),
        Pixel32::WHITE,
        Pixel32::BLACK,
    );
    let y = (TOP_PX_OFFSET + GLYPH_H) as usize;
    let row = |p: &[u32]| p[y * STRIDE as usize..(y + 8) * STRIDE as usize].to_vec();
    drop(con);
    if row(&pixels)[..8] != row(&reference)[..8] {
        return TestResult::Fail("first text row not painted below the header");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_set_reserved_keeps_newest_rows
);

fn smoke_console_footer_stays_free_of_text() -> TestResult {
    let mut pixels = vec![SENTINEL; (STRIDE * HEIGHT) as usize];
    let mut con = console(&mut pixels, Pixel32::WHITE);
    // 24px of text below the top band; keep the bottom 16px free.
    if con.set_reserved(0, 2 * GLYPH_H) != (2, 1) {
        return TestResult::Fail("footer did not shrink the grid to 1 row");
    }
    con.write_bytes(b"AB\nCD\nEF\nGH");
    drop(con);
    let footer = &pixels[((HEIGHT - 2 * GLYPH_H) * STRIDE) as usize..];
    let clear = footer.chunks(STRIDE as usize).all(|r| {
        r[..WIDTH as usize]
            .iter()
            .all(|&p| p == Pixel32::BLACK.raw())
    });
    if !clear {
        return TestResult::Fail("text or stale pixels in the footer band");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/console", smoke_console_footer_stays_free_of_text);

fn smoke_console_set_reserved_clamps_to_one_row() -> TestResult {
    let mut pixels = vec![SENTINEL; (STRIDE * HEIGHT) as usize];
    let mut con = console(&mut pixels, Pixel32::WHITE);
    // Asking for more than the screen keeps one row: header trimmed,
    // footer dropped, so the boot log never vanishes entirely.
    if con.set_reserved(1000, 1000) != (2, 1) || con.footer_px() != 0 {
        return TestResult::Fail("oversized reservation was not clamped to one row");
    }
    con.write_bytes(b"X");
    if con.chars[0] != b'X' {
        return TestResult::Fail("clamped console dropped text");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_set_reserved_clamps_to_one_row
);
