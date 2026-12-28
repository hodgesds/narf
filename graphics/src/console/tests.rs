// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::*;
use narf_kernel_test::{kernel_test_in, TestResult};

const GLYPH: u32 = 8;
const WIDTH: u32 = 16;
const HEIGHT: u32 = 56;
const STRIDE: u32 = 20;
const SENTINEL: u32 = 0x1234_5678;

fn blank() -> Vec<u32> {
    vec![SENTINEL; (STRIDE * HEIGHT) as usize]
}

/// Two columns and three rows.
fn console(pixels: &mut [u32], fg: Pixel32) -> FbConsole {
    assert_eq!(pixels.len(), (STRIDE * HEIGHT) as usize);
    // SAFETY: each test retains its backing pixels until the console drops.
    let fb = unsafe { Framebuffer::new(pixels.as_mut_ptr(), WIDTH, HEIGHT, STRIDE) };
    FbConsole::new(fb, fg, Pixel32::BLACK)
}

/// The pixels of a new console that shows `text`.
fn picture(text: &[u8], fg: Pixel32) -> Vec<u32> {
    let mut pixels = blank();
    console(&mut pixels, fg).write_bytes(text);
    pixels
}

/// Paint the text region red, unknown to the console.
fn overdraw(console: &mut FbConsole) {
    let height = HEIGHT - TOP_PX_OFFSET;
    console
        .fb
        .fill_rect(0, TOP_PX_OFFSET, WIDTH, height, Pixel32::RED);
}

/// The first pixel of every cell, row by row: whether it is still red.
fn untouched(pixels: &[u32]) -> Vec<bool> {
    let cell = |row: u32, col: u32| (TOP_PX_OFFSET + row * GLYPH) * STRIDE + col * GLYPH;
    (0..3)
        .flat_map(|row| [cell(row, 0), cell(row, 1)])
        .map(|at| pixels[at as usize] == Pixel32::RED.raw())
        .collect()
}

fn text(console: &FbConsole, vt: u32) -> alloc::string::String {
    let chars = console.screen(vt).map_or(&[][..], |s| s.vc.chars());
    chars.iter().filter_map(|&c| char::from_u32(c)).collect()
}

/// VT 2 with a screen, as [`prepare_vt`] gives it one.
fn add_second(console: &mut FbConsole) {
    let new = console.new_screen_like().expect("a shown screen");
    console.screens[2] = Some(new.build());
}

/// The tty output of a VT, in memory only.
fn write_tty(console: &mut FbConsole, vt: u32, bytes: &[u8]) {
    let screen = console.screen_mut(vt).expect("the VT has a screen");
    let mut rest = bytes;
    while !rest.is_empty() {
        let (taken, _) = screen.vc.write(rest);
        rest = &rest[taken..];
    }
}

fn smoke_console_repaint_draws_every_cell() -> TestResult {
    let mut pixels = blank();
    let mut actual = console(&mut pixels, Pixel32::WHITE);
    actual.write_bytes(b"AB\nCD\nEF");
    overdraw(&mut actual);
    actual.draw_all();
    if untouched(&pixels) != [true; 6] {
        return TestResult::Fail("a draw without a change drew cells");
    }
    actual.repaint_all();
    if pixels != picture(b"AB\nCD\nEF", Pixel32::WHITE) || actual.cursor() != (2, 2) {
        return TestResult::Fail("a repaint did not draw every cell");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/console", smoke_console_repaint_draws_every_cell);

/// A scroll draws the cells whose character changed, and no pixel is outside the text.
fn smoke_console_scroll_draws_changed_cells() -> TestResult {
    let mut pixels = blank();
    let mut actual = console(&mut pixels, Pixel32::WHITE);
    actual.write_bytes(b"AB\nAC\nAD");
    let mut expected = pixels.clone();
    actual.write_bytes(b"\n");
    if pixels != picture(b"AC\nAD\n", Pixel32::WHITE) || actual.cursor() != (0, 2) {
        return TestResult::Fail("the rows did not move up");
    }
    // Back to where it was, and the same scroll over red.
    let mut again = console(&mut expected, Pixel32::WHITE);
    again.write_bytes(b"AB\nAC\nAD");
    overdraw(&mut again);
    again.write_bytes(b"\n");
    if untouched(&expected) != [true, false, true, false, false, false] {
        return TestResult::Fail("a scroll drew cells that had not changed");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/console", smoke_console_scroll_draws_changed_cells);

/// Other colors in the palette show in the text that is there, and drawing through
/// [`FbConsole::fb_mut`] is drawn over.
fn smoke_console_draws_again_after_palette_and_external_drawing() -> TestResult {
    let mut pixels = blank();
    let mut actual = console(&mut pixels, Pixel32::WHITE);
    actual.write_bytes(b"AA\nAA");
    let red = [Pixel32::BLACK, Pixel32::RED].map(|p| {
        let [_, r, g, b] = p.raw().to_be_bytes();
        [r, g, b]
    });
    let mut palette = PALETTE;
    (palette[0], palette[7]) = (red[0], red[1]);
    if let Some(screen) = actual.shown_mut() {
        screen.vc.set_palette(palette);
    }
    actual.draw_all();
    if pixels != picture(b"AA\nAA", Pixel32::RED) {
        return TestResult::Fail("the text does not have the colors of the palette");
    }
    let height = HEIGHT - TOP_PX_OFFSET;
    actual
        .fb_mut()
        .fill_rect(0, TOP_PX_OFFSET, WIDTH, height, Pixel32::WHITE);
    actual.draw_all();
    if pixels != picture(b"AA\nAA", Pixel32::RED) {
        return TestResult::Fail("external drawing is still there");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_draws_again_after_palette_and_external_drawing
);

/// Every VT has its text and cursor to itself. Output of one that is not shown
/// draws nothing, and is on the screen once the VT is.
fn smoke_console_each_vt_has_its_own_text() -> TestResult {
    let mut pixels = blank();
    let mut actual = console(&mut pixels, Pixel32::WHITE);
    actual.write_bytes(b"AB\nCD");
    let first = pixels.clone();
    add_second(&mut actual);
    write_tty(&mut actual, 2, b"EF\r\nGH\r\nIJ\r\nK");
    actual.draw_all();
    if pixels != first || actual.cursor() != (2, 1) {
        return TestResult::Fail("output of a VT in the background reached the shown one");
    }
    actual.show(2);
    actual.draw_all();
    if pixels != picture(b"GH\nIJ\nK", Pixel32::WHITE) || actual.cursor() != (1, 2) {
        return TestResult::Fail("a VT did not come up with the text written to it");
    }
    actual.show(1);
    actual.draw_all();
    if pixels != first || actual.cursor() != (2, 1) {
        return TestResult::Fail("a VT's text did not survive a switch away and back");
    }
    // A smaller text region keeps the newest rows of every VT.
    actual.set_reserved(GLYPH, 0);
    if text(&actual, 1) != "ABCD" || text(&actual, 2) != "IJK " {
        return TestResult::Fail("the text of a VT was not fitted to the new grid");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/console", smoke_console_each_vt_has_its_own_text);

/// A console that replaces one of another size has the newest text of every VT.
fn smoke_console_of_another_size_keeps_the_text() -> TestResult {
    let mut pixels = blank();
    let mut old = console(&mut pixels, Pixel32::WHITE);
    old.write_bytes(b"AB\nCD\nEF");
    add_second(&mut old);
    write_tty(&mut old, 2, b"GH\r\nI");
    // One column wider, one row shorter.
    let (width, height, stride) = (WIDTH + GLYPH, HEIGHT - GLYPH, STRIDE + GLYPH);
    let mut wide = vec![SENTINEL; (stride * height) as usize];
    let mut expected = wide.clone();
    let new = |pixels: &mut [u32]| {
        // SAFETY: the backing pixels outlive both consoles.
        let fb = unsafe { Framebuffer::new(pixels.as_mut_ptr(), width, height, stride) };
        FbConsole::new(fb, Pixel32::WHITE, Pixel32::BLACK)
    };
    let mut actual = new(&mut wide);
    actual.adopt(old);
    actual.draw_all();
    let mut reference = new(&mut expected);
    reference.write_bytes(b"CD\nEF");
    if wide != expected || actual.cursor() != (2, 1) {
        return TestResult::Fail("the shown text did not come along");
    }
    if text(&actual, 2) != "GH I  " {
        return TestResult::Fail("the text of a hidden VT did not come along");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_of_another_size_keeps_the_text
);

/// `VT_RESIZE`: the text of a VT gets the size, in the top left corner, as far
/// as the screen has room, and the rest of the text region is background.
fn smoke_console_resize_clears_the_rest() -> TestResult {
    let mut pixels = blank();
    let mut actual = console(&mut pixels, Pixel32::WHITE);
    actual.write_bytes(b"AB\nCD\nE");
    add_second(&mut actual);
    if actual.resize(1, 3, 0).is_some() || actual.resize(1, 0, 4).is_some() {
        return TestResult::Fail("the console took a size that the screen has no room for");
    }
    overdraw(&mut actual);
    if actual.resize(1, 1, 2) != Some((1, 2)) || text(&actual, 1) != "AC" {
        return TestResult::Fail("the shown text did not get the size");
    }
    actual.draw_all();
    if pixels != picture(b"A\nC", Pixel32::WHITE) {
        return TestResult::Fail("the space beside the text is not background");
    }
    if actual.screen(2).map(|s| s.vc.size()) != Some((2, 3)) {
        return TestResult::Fail("another VT got the size too");
    }
    if actual.resize(1, 2, 3) != Some((2, 3)) || text(&actual, 1) != "A C   " {
        return TestResult::Fail("the console did not get its size back");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/console", smoke_console_resize_clears_the_rest);

/// While a display driver has the pixels, the console changes none of them,
/// neither for output nor for a switch or a new text region, and then draws the
/// text that was written meanwhile.
fn smoke_console_without_its_pixels_keeps_the_text() -> TestResult {
    let mut pixels = blank();
    let mut actual = console(&mut pixels, Pixel32::WHITE);
    actual.write_bytes(b"AA\nBB");
    let taken = pixels.clone();
    actual.painting = false;
    actual.write_bytes(b"\nCC\nD");
    actual.show(2);
    actual.repaint_all();
    actual.write_bytes(b"EE");
    actual.show(1);
    actual.repaint_all();
    actual.set_reserved(0, GLYPH);
    actual.draw_all();
    if pixels != taken {
        return TestResult::Fail("a console without its pixels drew on them");
    }
    actual.painting = true;
    actual.set_reserved(0, 0);
    actual.repaint_all();
    if pixels != picture(b"CC\nD", Pixel32::WHITE) || actual.cursor() != (1, 1) {
        return TestResult::Fail("the text written meanwhile was not drawn");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_without_its_pixels_keeps_the_text
);

/// Rows of the text keep to the region between the header and the footer.
fn smoke_console_text_stays_between_header_and_footer() -> TestResult {
    let mut pixels = blank();
    let mut con = console(&mut pixels, Pixel32::WHITE);
    con.write_bytes(b"AB\nCD\nEF");
    // 3 rows -> 2: the oldest row falls off the top, the cursor stays
    // at the end of the newest text, one row lower down the screen.
    if con.set_reserved(GLYPH, 0) != (2, 2) || text(&con, 1) != "CDEF" || con.cursor() != (2, 1) {
        return TestResult::Fail("a header did not keep the newest rows");
    }
    con.draw_all();
    let whole = picture(b"\nCD\nEF", Pixel32::WHITE);
    if pixels != whole {
        return TestResult::Fail("the text is not below the header");
    }
    if con.set_reserved(0, 2 * GLYPH) != (2, 1) {
        return TestResult::Fail("a footer did not shrink the grid to 1 row");
    }
    con.write_bytes(b"\nGH\nIJ");
    if pixels != picture(b"IJ", Pixel32::WHITE) {
        return TestResult::Fail("text or stale pixels in the footer band");
    }
    // Asking for more than the screen keeps one row: header trimmed,
    // footer dropped, so the boot log never vanishes entirely.
    if con.set_reserved(1000, 1000) != (2, 1) || con.footer_px() != 0 {
        return TestResult::Fail("oversized reservation was not clamped to one row");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_text_stays_between_header_and_footer
);

/// The attributes of a cell are its colors, and the cursor is the lowest rows of its cell
/// with the two exchanged.
fn smoke_console_draws_attributes_and_the_cursor() -> TestResult {
    let mut pixels = blank();
    let mut con = console(&mut pixels, Pixel32::WHITE);
    write_tty(&mut con, 1, b"\x1b[42m \x1b[7;42m ");
    con.draw_all();
    let at = |row: u32, col: u32| ((TOP_PX_OFFSET + row) * STRIDE + col * GLYPH) as usize;
    let green = Pixel32::rgb(0, 0xaa, 0).raw();
    if pixels[at(0, 0)] != green || pixels[at(0, 1)] != Pixel32::WHITE.raw() {
        return TestResult::Fail("the background is not the one of the attributes");
    }
    // An underline in the second row, then none.
    write_tty(&mut con, 1, b"\x1b[m\r\n");
    con.progress.cursor_on = true;
    con.draw_all();
    let column = |pixels: &[u32]| [6, 7].map(|row| pixels[at(GLYPH + row, 0)]);
    if column(&pixels) != [Pixel32::BLACK.raw(), Pixel32::WHITE.raw()] {
        return TestResult::Fail("the cursor is not an underline");
    }
    write_tty(&mut con, 1, b"\x1b[?25l");
    con.draw_all();
    if column(&pixels) != [Pixel32::BLACK.raw(); 2] {
        return TestResult::Fail("a hidden cursor is drawn");
    }
    // A block, which leaves the cell as it was when it moves on.
    write_tty(&mut con, 1, b"\x1b[?25h\x1b[?6c");
    con.draw_all();
    let block = column(&pixels) == [Pixel32::WHITE.raw(); 2];
    write_tty(&mut con, 1, b"\x1b[1;1H");
    con.draw_all();
    if !block || column(&pixels) != [Pixel32::BLACK.raw(); 2] {
        return TestResult::Fail("the cursor is not in its cell alone");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_draws_attributes_and_the_cursor
);

/// A font for one VT gives that VT the columns and rows that there is room for, and a map
/// and colors are kept apart from the text.
fn smoke_console_font_of_a_vt_decides_its_size() -> TestResult {
    let mut pixels = blank();
    let mut con = console(&mut pixels, Pixel32::WHITE);
    con.write_bytes(b"AB\nCD");
    add_second(&mut con);
    // Full glyphs of 9 by 12 pixels, and 512 of them.
    let full = vec![[0xffu8, 0x80]; 25 * 256];
    let font = |width, height, count| {
        let font = Font::new(width, height, count, height, full.as_flattened());
        font.map(Arc::new)
    };
    let (Some(tall), Some(large)) = (font(9, 12, 512), font(9, 25, 256)) else {
        return TestResult::Fail("a font was refused");
    };
    if con.set_font(1, large) || con.shown().map(|s| s.vc.size()) != Some((2, 3)) {
        return TestResult::Fail("a font without room for a row was taken");
    }
    if !con.set_font(1, tall) || text(&con, 1) != "AC" {
        return TestResult::Fail("the text did not get the size for the font");
    }
    if con.screen(2).map(|s| s.vc.size()) != Some((2, 3)) {
        return TestResult::Fail("another VT got the size too");
    }
    con.draw_all();
    let at = |x: u32, y: u32| ((TOP_PX_OFFSET + y) * STRIDE + x) as usize;
    let (on, off) = (Pixel32::WHITE.raw(), Pixel32::BLACK.raw());
    if [at(0, 0), at(8, 23), at(9, 0)].map(|at| pixels[at]) != [on, on, off] {
        return TestResult::Fail("the glyphs are not those of the font");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_font_of_a_vt_decides_its_size
);

/// The cursor of the shown VT goes on and off with each [`cursor::blink`], and stays on if
/// it is not to blink.
fn smoke_console_cursor_blinks() -> TestResult {
    use core::sync::atomic::Ordering;
    use narf_console::vt::{cursor_may_blink, set_cursor_blink};
    if !narf_console::vt::drawing() {
        return TestResult::Skip("a program has the display");
    }
    let mut pixels = blank();
    let mut con = console(&mut pixels, Pixel32::WHITE);
    write_tty(&mut con, 1, b"\x1b[16;300]");
    let before = (cursor::SHOWN.load(Ordering::Acquire), cursor_may_blink());
    cursor::SHOWN.store(false, Ordering::Release);
    set_cursor_blink(true);
    let original = GLOBAL_FB_CONSOLE.lock().replace(con);
    // The lowest row of the first cell.
    let at = ((TOP_PX_OFFSET + GLYPH - 1) * STRIDE) as usize;
    let on = |pixels: &[u32]| pixels[at] == Pixel32::WHITE.raw();
    draw();
    let mut seen = vec![(None, on(&pixels))];
    for _ in 0..3 {
        let ms = cursor::blink();
        seen.push((ms, on(&pixels)));
    }
    let _ = cursor::blink();
    set_cursor_blink(false);
    draw();
    seen.push((cursor::blink(), on(&pixels)));
    *GLOBAL_FB_CONSOLE.lock() = original;
    cursor::SHOWN.store(before.0, Ordering::Release);
    set_cursor_blink(before.1);
    let blinks = [true, false, true].map(|on| (Some(300), on));
    if seen[0] != (None, false) || seen[1..4] != blinks {
        return TestResult::Fail("the cursor does not go on and off");
    }
    if seen[4] != (None, true) {
        return TestResult::Fail("a cursor that does not blink is not on");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/console", smoke_console_cursor_blinks);

/// Selected cells have their colors exchanged, whatever was selected before, until the VT
/// has output or another one is shown. The pointer is on one cell alone.
fn smoke_console_selection_goes_with_the_next_output() -> TestResult {
    let mut pixels = blank();
    let mut con = console(&mut pixels, Pixel32::WHITE);
    con.write_bytes(b"AB\nCD");
    add_second(&mut con);
    let cells = |con: &FbConsole| con.shown().map(|s| s.vc.cells().to_vec());
    let plain = cells(&con);
    let inverted = |con: &FbConsole| -> Vec<usize> {
        let cells = cells(con).unwrap_or_default();
        (0..cells.len())
            .filter(|&at| cells[at] >> 8 == 0x70)
            .collect()
    };
    let mut seen = Vec::new();
    for range in [1..3, 2..6, 0..1, 0..0, 1..4] {
        con.select(1, range.clone());
        seen.push(inverted(&con) == range.collect::<Vec<_>>());
    }
    if seen != [true; 5] {
        return TestResult::Fail("other cells than the selected ones are inverted");
    }
    con.point(1, Some(0));
    con.point(1, Some(5));
    if inverted(&con) != [1, 2, 3, 5] {
        return TestResult::Fail("the pointer left something behind");
    }
    write_tty(&mut con, 2, b"E");
    let kept = inverted(&con).len() == 4;
    con.show(2);
    con.show(1);
    if !kept || cells(&con) != plain {
        return TestResult::Fail("a switch did not end the selection");
    }
    con.select(1, 0..6);
    con.print(1, b"\x08");
    if cells(&con) != plain {
        return TestResult::Fail("output did not end the selection");
    }
    TestResult::Pass
}
kernel_test_in!(
    "graphics/console",
    smoke_console_selection_goes_with_the_next_output
);

/// A blank screen is the background alone, and the text is on it again afterwards.
fn smoke_console_blank_screen_shows_no_text() -> TestResult {
    use narf_console::vt::{blanked, set_blanked};
    let before = blanked();
    set_blanked(false);
    let mut pixels = blank();
    let mut con = console(&mut pixels, Pixel32::WHITE);
    con.write_bytes(b"AB\nCD");
    set_blanked(true);
    con.write_bytes(b"\nEF");
    let empty = pixels == picture(b"", Pixel32::WHITE);
    set_blanked(false);
    con.draw_all();
    let text = pixels == picture(b"AB\nCD\nEF", Pixel32::WHITE);
    set_blanked(before);
    if !empty || !text {
        return TestResult::Fail("blanking is not about the whole text, or not undone");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/console", smoke_console_blank_screen_shows_no_text);

/// The cells of a screen are as many as Linux allows, however small the font is.
fn smoke_console_size_has_a_limit() -> TestResult {
    let taken = [(1920, 1080), (2048, 1024), (1, 1)].map(|(cols, rows)| size_allowed(cols, rows));
    let refused = [(3840, 2160), (2048, 1025), (0, 25), (80, 0), (65536, 65536)]
        .map(|(cols, rows)| size_allowed(cols, rows));
    if taken != [true; 3] || refused != [false; 5] {
        return TestResult::Fail("the limit of the cells is not the one of vc_do_resize");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/console", smoke_console_size_has_a_limit);
