// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::ucs::{fallback, is_double_width, is_zero_width, recompose};
use super::ucs_table::RECOMPOSE;
use super::unimap::{Charset, Lookup, UniMap};
use narf_kernel_test::{kernel_test_in, TestResult};

fn smoke_vt_unicode_widths() -> TestResult {
    const ZERO: [u32; 6] = [0x300, 0x36f, 0x200b, 0xfe0f, 0x1f3fb, 0xe0041];
    const TWO: [u32; 6] = [0x1100, 0x4e00, 0xff01, 0xac00, 0x1f600, 0x20000];
    const ONE: [u32; 6] = [0x20, 0x7e, 0xe9, 0x2500, 0x1f1e6, 0x10ffff];
    if !ZERO
        .iter()
        .all(|&c| is_zero_width(c) && !is_double_width(c))
    {
        return TestResult::Fail("a mark takes a column");
    }
    if !TWO.iter().all(|&c| is_double_width(c) && !is_zero_width(c)) {
        return TestResult::Fail("a wide character does not take two columns");
    }
    if ONE.iter().any(|&c| is_double_width(c) || is_zero_width(c)) {
        return TestResult::Fail("a character of one column has another width");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_unicode_widths);

fn smoke_vt_unicode_composition_and_fallback() -> TestResult {
    if !RECOMPOSE.windows(2).all(|w| w[0][..2] < w[1][..2]) {
        return TestResult::Fail("the pairs are not in order");
    }
    if recompose(0x65, 0x301) != Some(0xe9) || recompose(0x65, 0x65).is_some() {
        return TestResult::Fail("e and an acute accent are not é");
    }
    // Two marks: a letter with a circumflex and an acute accent.
    let bare = fallback(0x1ea5).and_then(fallback);
    if bare != Some(u32::from('a')) || fallback(0x2550) != Some(0x2500) {
        return TestResult::Fail("the simpler character is another one");
    }
    if fallback(u32::from('a')).is_some() || fallback(0x4e00).is_some() {
        return TestResult::Fail("a character that has no simpler one got one");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_unicode_composition_and_fallback);

/// `PIO_UNIMAP` adds to a map, and the last glyph for a character counts.
fn smoke_vt_unicode_map() -> TestResult {
    let mut map = UniMap::code_page_437();
    let ascii = (0x20..0x7fu16).all(|c| map.glyph(u32::from(c)) == Lookup::Glyph(c));
    if !ascii || map.glyph(0x2500) != Lookup::Glyph(0xc4) || map.character(0xc4) != 0x2500 {
        return TestResult::Fail("the map at boot is not that of code page 437");
    }
    if map.glyph(0xf1a5) != Lookup::Glyph(0x1a5)
        || map.glyph(0x1f600) != Lookup::Missing
        || map.glyph(0x07) != Lookup::Nothing
    {
        return TestResult::Fail("a character that no map decides about");
    }
    map.insert([(0x2500, 300), (0x2500, 301), (0x41, 600)]);
    if map.glyph(0x2500) != Lookup::Glyph(301) || map.glyph(0x41) != Lookup::Missing {
        return TestResult::Fail("the last entry for a character does not count");
    }
    if !map.pairs().windows(2).all(|w| w[0].0 < w[1].0) {
        return TestResult::Fail("a character is in the map twice");
    }
    let bytes = UniMap::code_page_437().bytes(Charset::IbmPc);
    if bytes[0x41] != 0x41 || bytes[0xe1] != 0xe1 {
        return TestResult::Fail("a glyph does not lead back to its byte");
    }
    let lines = [b'q', b'x', b'a'].map(|b| Charset::Graphics.to_unicode(b));
    if lines != [0x2500, 0x2502, 0x2592] || Charset::Latin1.to_unicode(b'q') != 0x71 {
        return TestResult::Fail("the line drawing characters are others");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_unicode_map);
