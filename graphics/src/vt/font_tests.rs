// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::font::Font;
use crate::{font8x8, Framebuffer, Pixel32};
use alloc::vec;
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_vt_built_in_font_has_code_page_437() -> TestResult {
    let font = Font::built_in();
    if (font.width(), font.height(), font.count()) != (8, 8, 256) {
        return TestResult::Fail("the built-in font has another size");
    }
    let rows = |glyph: u16| [0, 1, 2, 3, 4, 5, 6, 7].map(|y| (font.row(glyph, y) >> 56) as u8);
    if rows(0x41) != font8x8::lookup(b'A') {
        return TestResult::Fail("the letters are others than those of the 8x8 font");
    }
    // All but 0, the space and the space at 0xff show something.
    if (1..0xff).any(|glyph| glyph != 0x20 && rows(glyph) == [0; 8]) {
        return TestResult::Fail("a glyph of code page 437 is empty");
    }
    // Lines meet those of the next cell.
    let (across, down) = (rows(0xc4), rows(0xb3));
    if across[3] != 0xff || down != [0x18; 8] || rows(0xc5)[3] != 0xff || rows(0xc5)[7] != 0x18 {
        return TestResult::Fail("the lines have gaps");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_built_in_font_has_code_page_437);

fn smoke_vt_font_sizes_and_data() -> TestResult {
    // 12 pixels wide, 3 high, with 32 rows for each glyph.
    let mut data = vec![0u8; 2 * 32 * 256];
    let at = 2 * 32 * 65;
    data[at..at + 6].copy_from_slice(&[0x80, 0x10, 0x01, 0x00, 0xff, 0xf0]);
    let Some(font) = Font::new(12, 3, 256, 32, &data) else {
        return TestResult::Fail("a font of 12 by 3 pixels was refused");
    };
    if font.export(32) != data || font.row(65, 0) != 0x8010 << 48 || font.row(600, 0) != 0 {
        return TestResult::Fail("the font does not give back what it got");
    }
    let refused = [
        Font::new(65, 8, 256, 32, &data),
        Font::new(8, 129, 256, 129, &data),
        Font::new(8, 8, 100, 32, &data),
        Font::new(8, 33, 256, 32, &data),
        Font::new(16, 8, 512, 32, &data),
    ];
    if refused.iter().any(Option::is_some) {
        return TestResult::Fail("a font that does not fit was taken");
    }

    let mut pixels = vec![0u32; 20 * 4];
    // SAFETY: `pixels` outlives the framebuffer.
    let mut fb = unsafe { Framebuffer::new(pixels.as_mut_ptr(), 16, 4, 20) };
    let colors = [Pixel32::WHITE, Pixel32::BLACK];
    fb.draw_glyph((4, 1), &font, 65, colors, 1);
    fb.draw_glyph((5, 1), &font, 65, colors, 0);
    fb.draw_glyph((0, 2), &font, 65, colors, 0);
    let (on, off) = (Pixel32::WHITE.raw(), Pixel32::BLACK.raw());
    let row = |y: usize| &pixels[20 * y + 4..20 * y + 16];
    let mut first = [off; 12];
    (first[0], first[11]) = (on, on);
    let mut second = [off; 12];
    second[7] = on;
    if row(1) != first || row(2) != second || row(3) != [off; 12] {
        return TestResult::Fail("the pixels are not those of the glyph");
    }
    if pixels[..20] != [0; 20] || pixels.chunks(20).any(|row| row[..4] != [0; 4]) {
        return TestResult::Fail("a pixel outside of the glyph was written");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_font_sizes_and_data);
