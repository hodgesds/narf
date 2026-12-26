// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

use super::vc::Vc;
use super::vc_tests::{rows, vc};
use alloc::vec;
use alloc::vec::Vec;
use narf_console::vt::{VtAnswer, VtEvent, KBD_CURSOR, KBD_NEWLINE, KBD_REPEAT};
use narf_kernel_test::{kernel_test_in, TestResult};

/// Write all of `bytes`, and what they asked for.
fn write(vc: &mut Vc, bytes: &[u8]) -> Vec<VtEvent> {
    let mut rest = bytes;
    let mut events = Vec::new();
    while !rest.is_empty() {
        let (taken, event) = vc.write(rest);
        events.extend(event);
        rest = &rest[taken..];
    }
    events
}

fn smoke_vt_escape_moves_the_cursor() -> TestResult {
    let mut vc = vc(10, 5);
    let mut at = |bytes: &[u8]| {
        let _ = write(&mut vc, bytes);
        vc.cursor()
    };
    let places = [
        (at(b"\x1b[3;4H"), (3, 2)),
        (at(b"\x1b[2A\x1b[C"), (4, 0)),
        (at(b"\x1b[99B\x1b[99D"), (0, 4)),
        (at(b"\x1b[4294967295;4294967295H"), (0, 0)),
        (at(b"\x1b[5G\x1b[3d"), (4, 2)),
        (at(b"\r\t"), (8, 2)),
        (at(b"\r\n\n\n\n"), (0, 4)),
        (at(b"\x1b7\x1b[H\x1b8"), (0, 4)),
        // The region from row 2 to 4, and the origin in it.
        (at(b"\x1b[2;4r\x1b[?6h\x1b[99;2H"), (1, 3)),
        (at(b"\x1b[?6l\x1b[r"), (0, 0)),
        // A control character within a sequence counts.
        (at(b"\x1b[2\n;3H"), (2, 1)),
    ];
    if places.iter().any(|(is, want)| is != want) {
        return TestResult::Fail("a sequence moved the cursor to another place");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_escape_moves_the_cursor);

fn smoke_vt_escape_edits_the_screen() -> TestResult {
    let mut vc = vc(4, 4);
    let _ = write(
        &mut vc,
        b"aaaabbbbccccdddd\x1b[2;3H\x1b[K\x1b[3H\x1b[1K\x1b[4;2H\x1b[P\x1b[@",
    );
    if rows(&vc) != ["aaaa", "bb  ", " ccc", "d dd"] {
        return TestResult::Fail("a sequence changed other characters than it should");
    }
    let _ = write(&mut vc, b"\x1b[2H\x1b[L\x1b[1;1H\x1b[M");
    if rows(&vc) != ["    ", "bb  ", " ccc", "    "] {
        return TestResult::Fail("a row was not inserted, or not deleted");
    }
    // Scrolling stays in the region; insert mode; no wrap.
    let _ = write(
        &mut vc,
        b"\x1bcA\r\nB\r\nC\r\nD\x1b[2;3r\x1b[3H\n\x1b[r\x1b[4h\x1b[HX\x1b[4l",
    );
    if rows(&vc) != ["XA  ", "C   ", "    ", "D   "] {
        return TestResult::Fail("the scrolling region or insert mode does not work");
    }
    let _ = write(&mut vc, b"\x1b[?7l\x1b[4Habcdefg\x1b[?7h");
    if rows(&vc)[3] != "abcg" {
        return TestResult::Fail("text went on without automatic wrap");
    }
    let _ = write(&mut vc, b"\x1b[?1049hnew\x1b[?1049l");
    if rows(&vc)[0] != "XA  " || rows(&vc)[3] != "abcg" {
        return TestResult::Fail("the screen did not come back");
    }
    let _ = write(&mut vc, b"\x1b#8");
    if rows(&vc) != ["EEEE"; 4] {
        return TestResult::Fail("DECALN did not fill the screen");
    }
    // Strings that are not for this terminal, and sequences that it does not know.
    let _ = write(
        &mut vc,
        b"\x1bc\x1b]0;title\n\x07\x1bPdata\x1b\\\x1b[>1;2z\x1b[1:2mok",
    );
    if rows(&vc)[0] != "ok  " {
        return TestResult::Fail("a string or an unknown sequence was shown");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_escape_edits_the_screen);

fn smoke_vt_escape_sets_attributes() -> TestResult {
    let attr = |sequence: &[u8]| {
        let mut vc = vc(2, 1);
        let _ = write(&mut vc, sequence);
        let _ = write(&mut vc, b"x");
        vc.cells()[0] >> 8
    };
    let seen = [
        (attr(b""), 0x07),
        (attr(b"\x1b[31;44m"), 0x14),
        (attr(b"\x1b[1;33m"), 0x0e),
        (attr(b"\x1b[7m"), 0x70),
        (attr(b"\x1b[4m"), 0x03),
        (attr(b"\x1b[2m"), 0x08),
        (attr(b"\x1b[3m"), 0x02),
        (attr(b"\x1b[5m"), 0x87),
        (attr(b"\x1b[92;102m"), 0x2a),
        (attr(b"\x1b[38;5;196;48;5;21m"), 0x1c),
        (attr(b"\x1b[38;2;0;200;0;1m"), 0x0a),
        (attr(b"\x1b[38;5m"), 0x07),
        (attr(b"\x1b[31;0m"), 0x07),
        (attr(b"\x1b[31m\x1b[39m"), 0x07),
        // The color of underlined text is red, and the colors stay.
        (attr(b"\x1b[1;1]\x1b[4m"), 0x04),
        (attr(b"\x1b[32m\x1b[8]\x1b[m"), 0x02),
        (attr(b"\x1b[?5h"), 0x70),
        // More parameters than there are end the sequence.
        (attr(b"\x1b[;;;;;;;;;;;;;;;;;;31m"), 0x07),
    ];
    if seen.iter().any(|(is, want)| is != want) {
        return TestResult::Fail("SGR gave text another attribute");
    }
    let mut vc = vc(2, 1);
    let _ = write(&mut vc, b"\x1b]P1102030");
    let set = vc.palette[1];
    let _ = write(&mut vc, b"\x1b]R");
    if set != [0x10, 0x20, 0x30] || vc.palette[1] != [0xaa, 0, 0] {
        return TestResult::Fail("the palette was not set, or not reset");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_escape_sets_attributes);

fn smoke_vt_escape_characters() -> TestResult {
    let show = |bytes: &[u8]| {
        let mut vc = vc(6, 1);
        let _ = write(&mut vc, bytes);
        let glyphs: Vec<u8> = vc.cells().iter().map(|&cell| cell as u8).collect();
        (glyphs, vc.chars().to_vec(), vc.cursor().0)
    };
    // é, the same of two characters, a wide one, a mark on it, and broken UTF-8.
    if show("é".as_bytes()).0[0] != 0x82 || show("e\u{301}".as_bytes()).1[..2] != [0xe9, 0x20] {
        return TestResult::Fail("é is another character");
    }
    let (_, chars, x) = show("\u{4e00}\u{301}a".as_bytes());
    if chars[..3] != [0x4e00, 0x301, 0x61] || x != 3 {
        return TestResult::Fail("a wide character does not have its two columns");
    }
    let (glyphs, chars, x) = show(b"\xc3(\xe0\x80\x80\xff");
    if glyphs[..4] != [4, b'(', 4, 4] || chars[0] != 0xfffd || x != 4 {
        return TestResult::Fail("bytes that are no UTF-8 do not show as such");
    }
    // Lines through G1, through UTF-8, and a character that only a simpler one shows.
    let lines = [
        show(b"\x0eq\x0f"),
        show("\u{2500}".as_bytes()),
        show("\u{2501}".as_bytes()),
        show(b"\x1b%@\x1b(0q"),
        show(b"\x1b%@\x1b(U\xc4"),
    ];
    if lines.iter().any(|(glyphs, _, _)| glyphs[0] != 0xc4) {
        return TestResult::Fail("a line is another character");
    }
    if show(b"\x1b%@\xe9").0[0] != 0x82 {
        return TestResult::Fail("Latin 1 does not work without UTF-8");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_escape_characters);

fn smoke_vt_escape_answers_and_asks() -> TestResult {
    let mut vc = vc(80, 25);
    let mut ask = |bytes: &[u8]| write(&mut vc, bytes);
    let answer = |text: &[u8]| VtEvent::Answer(VtAnswer::new(text));
    let keys = |on, off| VtEvent::Keyboard { on, off };
    let seen = [
        (ask(b"\x1b[5n"), vec![answer(b"\x1b[0n")]),
        (ask(b"ab\x1b[6nc"), vec![answer(b"\x1b[1;3R")]),
        (ask(b"\x1b[c\x1bZ"), vec![answer(b"\x1b[?6c"); 2]),
        (ask(b"\x1b[?1;8h"), vec![keys(KBD_CURSOR | KBD_REPEAT, 0)]),
        (
            ask(b"\x1b[20h\x1b[20l"),
            vec![keys(KBD_NEWLINE, 0), keys(0, KBD_NEWLINE)],
        ),
        (ask(b"\x1b[3q"), vec![VtEvent::Lamps(4)]),
        (
            ask(b"\x07"),
            vec![VtEvent::Bell {
                pitch: 750,
                ms: 125,
            }],
        ),
        (ask(b"\x1b[11;0]\x07"), vec![]),
        (ask(b"\x1b[9;99]"), vec![VtEvent::BlankAfter(3600)]),
        (
            ask(b"\x1b[12;3]\x1b[15]"),
            vec![VtEvent::Switch(Some(3)), VtEvent::Switch(None)],
        ),
        (ask(b"\x1bc"), vec![VtEvent::ResetKeyboard]),
    ];
    if seen.iter().any(|(is, want)| is != want) {
        return TestResult::Fail("a sequence did not ask for what it should");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_escape_answers_and_asks);

/// One write moves no more cells than the console may be locked for, and says where it
/// stopped.
fn smoke_vt_escape_stops_after_much_work() -> TestResult {
    let mut vc = vc(512, 128);
    let taken = [
        vc.write(b"\x1b[128HA\x0b\x0bB"),
        vc.write(b"\x0bB"),
        vc.write(b"B"),
    ];
    if taken != [(8, None), (1, None), (1, None)] {
        return TestResult::Fail("a write did not stop where it should");
    }
    let at = |row: usize, col: usize| vc.chars()[row * 512 + col];
    if (at(125, 0), at(127, 1)) != (0x41, 0x42) {
        return TestResult::Fail("the text did not scroll as it should");
    }
    TestResult::Pass
}
kernel_test_in!("graphics/vt", smoke_vt_escape_stops_after_much_work);
