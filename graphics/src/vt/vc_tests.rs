// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::font::Font;
use super::unimap::UniMap;
use super::vc::{Scroll, Vc, PALETTE};
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_kernel_test::{kernel_test_in, TestResult};

pub(super) fn vc(cols: u32, rows: u32) -> Vc {
    let map = Arc::new(UniMap::code_page_437());
    Vc::new(cols, rows, Arc::new(Font::built_in()), map, PALETTE)
}

/// The glyphs of the screen, a string for each row.
pub(super) fn rows(vc: &Vc) -> Vec<String> {
    vc.cells()
        .chunks_exact(vc.size().0 as usize)
        .map(|row| row.iter().map(|&cell| char::from(cell as u8)).collect())
        .collect()
}

/// A font of 512 glyphs, all empty.
pub(super) fn wide_font() -> Arc<Font> {
    static EMPTY: [u8; 8 * 512] = [0; 8 * 512];
    let font = Font::new(8, 8, 512, 8, &EMPTY);
    Arc::new(font.unwrap_or_else(Font::built_in))
}

/// Kernel messages: a line feed goes to the start of the next row, and the last column
/// is kept until there is more.
fn smoke_vt_screen_prints_messages() -> TestResult {
    let mut vc = vc(4, 2);
    vc.print(b"abcd");
    if vc.cursor() != (3, 0) || !vc.wraps_next() || rows(&vc) != ["abcd", "    "] {
        return TestResult::Fail("the cursor left the last column too early");
    }
    vc.print(b"\nef\x08g\nh");
    if rows(&vc) != ["eg  ", "h   "] || vc.cursor() != (1, 1) {
        return TestResult::Fail("the text did not scroll as it should");
    }
    vc.print(b"\x1b");
    if vc.cells()[5] & 0xff != 0x1b {
        return TestResult::Fail("a message was taken for a control function");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_screen_prints_messages);

fn smoke_vt_screen_moves_and_erases_cells() -> TestResult {
    let mut vc = vc(5, 4);
    vc.print(b"aaaaabbbbbcccccddddd");
    vc.goto(1, 1);
    vc.insert_chars(2);
    vc.goto(3, 2);
    vc.delete_chars(9);
    vc.goto(0, 3);
    vc.erase_chars(2);
    if rows(&vc) != ["aaaaa", "b  bb", "ccc  ", "  ddd"] {
        return TestResult::Fail("characters were not inserted, deleted or erased");
    }
    let _ = vc.take_dirty();
    vc.scroll(1, 3, Scroll::Down, 1);
    if rows(&vc) != ["aaaaa", "     ", "b  bb", "  ddd"] || vc.take_dirty() != (1..3) {
        return TestResult::Fail("other rows than those of the region moved");
    }
    // Never the whole region, and never more than there is.
    vc.scroll(0, 4, Scroll::Up, 100);
    vc.scroll(2, 9, Scroll::Up, 1);
    vc.scroll(3, 4, Scroll::Up, 1);
    if rows(&vc) != ["  ddd", "     ", "     ", "     "] {
        return TestResult::Fail("a scroll by more than the region");
    }
    vc.goto(-5, i32::MAX);
    if vc.cursor() != (0, 3) {
        return TestResult::Fail("the cursor left the screen");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_screen_moves_and_erases_cells);

/// `vc_do_resize` keeps the rows from the top, or those around a cursor that is below
/// the new screen; the console's own resize keeps the newest.
fn smoke_vt_screen_resize_keeps_the_text() -> TestResult {
    let filled = || {
        let mut vc = vc(2, 6);
        vc.print(b"aabbccddeeff");
        vc
    };
    let mut top = filled();
    top.goto(1, 2);
    top.resize(3, 2);
    if rows(&top) != ["aa ", "bb "] || top.cursor() != (1, 1) {
        return TestResult::Fail("the first rows did not stay");
    }
    let mut bottom = filled();
    bottom.goto(0, 5);
    bottom.resize(1, 2);
    if rows(&bottom) != ["e", "f"] || bottom.cursor() != (0, 1) {
        return TestResult::Fail("the last rows did not stay");
    }
    let mut middle = filled();
    middle.goto(0, 3);
    middle.resize(2, 2);
    if rows(&middle) != ["cc", "dd"] {
        return TestResult::Fail("the rows around the cursor did not stay");
    }
    let mut newest = filled();
    newest.goto(0, 4);
    newest.refit_newest(2, 3);
    if rows(&newest) != ["cc", "dd", "ee"] || newest.cursor() != (0, 2) {
        return TestResult::Fail("the newest rows did not stay");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_screen_resize_keeps_the_text);

/// With 512 glyphs a cell has a bit less for its colors, and back.
fn smoke_vt_screen_changes_with_the_font() -> TestResult {
    let mut vc = vc(2, 1);
    vc.write_cells(0, &[0x1741, 0x4742], 0xffff);
    let before = vc.cells().to_vec();
    let split: Vec<_> = before.iter().map(|&cell| vc.split_cell(cell)).collect();
    vc.set_font(wide_font());
    let after: Vec<_> = vc.cells().iter().map(|&cell| vc.split_cell(cell)).collect();
    if split != [(0x41, 7, 1), (0x42, 7, 4)] || after != split {
        return TestResult::Fail("a font of 512 glyphs changed what the cells are");
    }
    vc.print(b"z");
    if vc.split_cell(vc.cells()[0]) != (0x7a, 7, 0) {
        return TestResult::Fail("new text has other colors with 512 glyphs");
    }
    vc.write_cells(0, &before, 0xffff);
    vc.set_font(Arc::new(Font::built_in()));
    vc.write_cells(1, &[0x0043, 0x0044], 0x00ff);
    if vc.cells()[1] & 0xff != 0x43 || vc.chars()[1] != 0x43 {
        return TestResult::Fail("a character that was written to a cell is not there");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_screen_changes_with_the_font);
