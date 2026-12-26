// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! What the console has to know about a Unicode character: its columns, the character
//! that it is together with a mark, and a simpler one to show in its place.
//!
//! Linux ref: `drivers/tty/vt/ucs.c`.

use super::ucs_table::{DOUBLE_WIDTH, DOUBLE_WIDTH_BMP, RECOMPOSE, ZERO_WIDTH, ZERO_WIDTH_BMP};
use core::cmp::Ordering;

fn in_ranges<T: Copy + Ord>(ranges: &[(T, T)], c: T) -> bool {
    ranges
        .binary_search_by(|&(first, last)| {
            if last < c {
                Ordering::Less
            } else if first > c {
                Ordering::Greater
            } else {
                Ordering::Equal
            }
        })
        .is_ok()
}

/// `ucs_is_zero_width`.
pub fn is_zero_width(c: u32) -> bool {
    match u16::try_from(c) {
        Ok(c) => in_ranges(ZERO_WIDTH_BMP, c),
        Err(_) => in_ranges(ZERO_WIDTH, c),
    }
}

/// `ucs_is_double_width`.
pub fn is_double_width(c: u32) -> bool {
    match u16::try_from(c) {
        Ok(c) => in_ranges(DOUBLE_WIDTH_BMP, c),
        Err(_) => in_ranges(DOUBLE_WIDTH, c),
    }
}

/// `ucs_recompose`: the character that `base` with `mark` is.
pub fn recompose(base: u32, mark: u32) -> Option<u32> {
    let (base, mark) = (u16::try_from(base).ok()?, u16::try_from(mark).ok()?);
    let at = RECOMPOSE
        .binary_search_by(|entry| (entry[0], entry[1]).cmp(&(base, mark)))
        .ok()?;
    Some(u32::from(RECOMPOSE[at][2]))
}

/// `ucs_get_fallback`: a simpler character that stands in for `c`, which the font does
/// not have. The answer may need one itself. It is never `c`.
pub fn fallback(c: u32) -> Option<u32> {
    let c = u16::try_from(c).ok()?;
    let simple = match c {
        // Spaces.
        0x00a0 | 0x2000..=0x200a | 0x202f | 0x205f | 0x3000 => ' ',
        // Hyphens and dashes, quotation marks, bullets, an ellipsis.
        0x2010..=0x2015 | 0x2043 | 0x2212 => '-',
        0x2018 | 0x2019 | 0x201b | 0x2032 | 0x00b4 => '\'',
        0x201a => ',',
        0x201c..=0x201f | 0x2033 | 0x00a8 => '"',
        0x2020 | 0x2021 => '+',
        0x2022 | 0x2023 | 0x25cf | 0x25e6 | 0x00b7 => '*',
        0x2026 | 0x22ef => '.',
        0x2039 | 0x3008 => '<',
        0x203a | 0x3009 => '>',
        0x2044 | 0x2215 | 0x2571 => '/',
        0x2572 | 0x2216 => '\\',
        0x2573 | 0x00d7 | 0x2715..=0x2718 => 'x',
        0x2713 | 0x2714 => 'v',
        0x2217 | 0x2605 | 0x2606 => '*',
        0x223c => '~',
        0x00a6 | 0x2223 | 0x23d0 => '|',
        0x00a9 => 'c',
        0x00ae => 'r',
        0x00b2 => '2',
        0x00b3 => '3',
        0x00b9 => '1',
        0x00ba | 0x00b0 => 'o',
        0x00aa => 'a',
        0x00c6 => 'A',
        0x00e6 => 'a',
        0x00d0 | 0x0110 => 'D',
        0x00f0 | 0x0111 => 'd',
        0x00d8 => 'O',
        0x00f8 => 'o',
        0x00de => 'T',
        0x00fe => 't',
        0x00df => 's',
        0x0131 => 'i',
        0x0141 => 'L',
        0x0142 => 'l',
        0x0152 => 'O',
        0x0153 => 'o',
        0x20ac => 'E',
        0x00a3 => 'L',
        0x00a5 => 'Y',
        // Wide forms of ASCII.
        0xff01..=0xff5e => return Some(u32::from(c - 0xfee0)),
        // Heavy, dashed and double lines are drawn as light ones, rounded corners as
        // square ones.
        0x2501 | 0x2504 | 0x2505 | 0x2508 | 0x2509 | 0x254c | 0x254d | 0x2550 | 0x2574 | 0x2576
        | 0x2578 | 0x257a | 0x257c | 0x257e => '\u{2500}',
        0x2503 | 0x2506 | 0x2507 | 0x250a | 0x250b | 0x254e | 0x254f | 0x2551 | 0x2575 | 0x2577
        | 0x2579 | 0x257b | 0x257d | 0x257f => '\u{2502}',
        0x250d..=0x250f | 0x2552..=0x2554 | 0x256d => '\u{250c}',
        0x2511..=0x2513 | 0x2555..=0x2557 | 0x256e => '\u{2510}',
        0x2515..=0x2517 | 0x2558..=0x255a | 0x2570 => '\u{2514}',
        0x2519..=0x251b | 0x255b..=0x255d | 0x256f => '\u{2518}',
        0x251d..=0x2523 | 0x255e..=0x2560 => '\u{251c}',
        0x2525..=0x252b | 0x2561..=0x2563 => '\u{2524}',
        0x252d..=0x2533 | 0x2564..=0x2566 => '\u{252c}',
        0x2535..=0x253b | 0x2567..=0x2569 => '\u{2534}',
        0x253d..=0x254b | 0x256a..=0x256c => '\u{253c}',
        0x2500 => '-',
        0x2502 => '|',
        0x250c | 0x2510 | 0x2514 | 0x2518 | 0x251c | 0x2524 | 0x252c | 0x2534 | 0x253c => '+',
        0x2580..=0x259f => '#',
        0x2190 | 0x25c0 | 0x25c4 => '<',
        0x2192 | 0x25b6 | 0x25ba => '>',
        0x2191 | 0x25b2 => '^',
        0x2193 | 0x25bc => 'v',
        // Without its mark.
        _ => {
            let entry = RECOMPOSE.iter().find(|entry| entry[2] == c)?;
            return Some(u32::from(entry[0]));
        }
    };
    Some(u32::from(simple))
}
