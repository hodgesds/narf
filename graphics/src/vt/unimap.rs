// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Which glyph of a font shows a character, and the character sets that a VT turns
//! single bytes into Unicode with.
//!
//! Linux ref: `drivers/tty/vt/consolemap.c`, `cp437.uni`.

use alloc::vec;
use alloc::vec::Vec;

/// `MAX_GLYPH`: glyphs that a font can have.
pub const MAX_GLYPHS: u16 = 512;

/// `UNI_DIRECT_BASE`: from here on a character is a position in the font.
const DIRECT: u32 = 0xf000;

/// `IBMPC_MAP` from 0x80 on: code page 437.
#[rustfmt::skip]
static CP437_HIGH: [u16; 128] = [
    0x00c7, 0x00fc, 0x00e9, 0x00e2, 0x00e4, 0x00e0, 0x00e5, 0x00e7,
    0x00ea, 0x00eb, 0x00e8, 0x00ef, 0x00ee, 0x00ec, 0x00c4, 0x00c5,
    0x00c9, 0x00e6, 0x00c6, 0x00f4, 0x00f6, 0x00f2, 0x00fb, 0x00f9,
    0x00ff, 0x00d6, 0x00dc, 0x00a2, 0x00a3, 0x00a5, 0x20a7, 0x0192,
    0x00e1, 0x00ed, 0x00f3, 0x00fa, 0x00f1, 0x00d1, 0x00aa, 0x00ba,
    0x00bf, 0x2310, 0x00ac, 0x00bd, 0x00bc, 0x00a1, 0x00ab, 0x00bb,
    0x2591, 0x2592, 0x2593, 0x2502, 0x2524, 0x2561, 0x2562, 0x2556,
    0x2555, 0x2563, 0x2551, 0x2557, 0x255d, 0x255c, 0x255b, 0x2510,
    0x2514, 0x2534, 0x252c, 0x251c, 0x2500, 0x253c, 0x255e, 0x255f,
    0x255a, 0x2554, 0x2569, 0x2566, 0x2560, 0x2550, 0x256c, 0x2567,
    0x2568, 0x2564, 0x2565, 0x2559, 0x2558, 0x2552, 0x2553, 0x256b,
    0x256a, 0x2518, 0x250c, 0x2588, 0x2584, 0x258c, 0x2590, 0x2580,
    0x03b1, 0x00df, 0x0393, 0x03c0, 0x03a3, 0x03c3, 0x00b5, 0x03c4,
    0x03a6, 0x0398, 0x03a9, 0x03b4, 0x221e, 0x03c6, 0x03b5, 0x2229,
    0x2261, 0x00b1, 0x2265, 0x2264, 0x2320, 0x2321, 0x00f7, 0x2248,
    0x00b0, 0x2219, 0x00b7, 0x221a, 0x207f, 0x00b2, 0x25a0, 0x00a0,
];

/// `IBMPC_MAP` below 0x20.
#[rustfmt::skip]
static CP437_LOW: [u16; 32] = [
    0x0000, 0x263a, 0x263b, 0x2665, 0x2666, 0x2663, 0x2660, 0x2022,
    0x25d8, 0x25cb, 0x25d9, 0x2642, 0x2640, 0x266a, 0x266b, 0x263c,
    0x25b6, 0x25c0, 0x2195, 0x203c, 0x00b6, 0x00a7, 0x25ac, 0x21a8,
    0x2191, 0x2193, 0x2192, 0x2190, 0x221f, 0x2194, 0x25b2, 0x25bc,
];

/// `GRAF_MAP` from 0x5f to 0x7e: the line drawing characters of a VT100.
#[rustfmt::skip]
static VT100_GRAPHICS: [u16; 32] = [
    0x00a0, 0x25c6, 0x2592, 0x2409, 0x240c, 0x240d, 0x240a, 0x00b0,
    0x00b1, 0x2591, 0x240b, 0x2518, 0x2510, 0x250c, 0x2514, 0x253c,
    0x23ba, 0x23bb, 0x2500, 0x23bc, 0x23bd, 0x251c, 0x2524, 0x2534,
    0x252c, 0x2502, 0x2264, 0x2265, 0x03c0, 0x2260, 0x00a3, 0x00b7,
];

/// `enum translation_map`: what a byte of the output is, unless that is UTF-8.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Charset {
    /// `LAT1_MAP`.
    Latin1,
    /// `GRAF_MAP`.
    Graphics,
    /// `IBMPC_MAP`.
    IbmPc,
    /// `USER_MAP`: the one of `PIO_SCRNMAP` ([`narf_console::vt::screen_map`]).
    User,
}

impl Charset {
    /// `translations[charset][byte]`.
    pub fn to_unicode(self, byte: u8) -> u16 {
        let wide = u16::from(byte);
        match (self, byte) {
            (Charset::User, _) => narf_console::vt::screen_map_entry(byte),
            (Charset::Graphics, 0x2b) => 0x2192,
            (Charset::Graphics, 0x2c) => 0x2190,
            (Charset::Graphics, 0x2d) => 0x2191,
            (Charset::Graphics, 0x2e) => 0x2193,
            (Charset::Graphics, 0x30) => 0x2588,
            (Charset::Graphics, 0x5f..=0x7e) => VT100_GRAPHICS[usize::from(byte - 0x5f)],
            (Charset::IbmPc, 0..=0x1f) => CP437_LOW[usize::from(byte)],
            (Charset::IbmPc, 0x7f) => 0x2302,
            (Charset::IbmPc, 0x80..) => CP437_HIGH[usize::from(byte - 0x80)],
            _ => wide,
        }
    }
}

/// The answer of [`UniMap::glyph`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lookup {
    /// The glyph that shows the character.
    Glyph(u16),
    /// The character shows nothing: it is a control character.
    Nothing,
    /// There is none for it.
    Missing,
}

/// `struct uni_pagedict`: the glyphs for the characters below U+10000.
#[derive(Clone, Debug, Default)]
pub struct UniMap {
    /// Character and glyph, each character once, in order.
    pairs: Vec<(u16, u16)>,
    /// `inverse_trans_unicode`: the character of each glyph, once there are pairs.
    inverse: Vec<u16>,
}

impl UniMap {
    /// `con_set_default_unimap`, `dfont_unitable`: the map for a font with the glyphs of
    /// code page 437 in their places, as the built-in font has them.
    pub fn code_page_437() -> Self {
        /// Characters that share a glyph with another.
        const MORE: [(u16, u16); 7] = [
            (0x25c6, 0x04),
            (0xfffd, 0x04),
            (0x25ba, 0x10),
            (0x25c4, 0x11),
            (0x03bc, 0xe6),
            (0x2126, 0xea),
            (0x2208, 0xee),
        ];
        let mut map = Self::default();
        let glyphs = (1..=u8::MAX).map(|glyph| (Charset::IbmPc.to_unicode(glyph), glyph));
        map.insert(glyphs.map(|(c, glyph)| (c, u16::from(glyph))).chain(MORE));
        map
    }

    /// `con_insert_unipair` for each of `pairs`, a character and its glyph; a later one
    /// counts more than an earlier one. Without a glyph that a font can have, the
    /// character has none any more.
    pub fn insert(&mut self, pairs: impl IntoIterator<Item = (u16, u16)>) {
        self.pairs.extend(pairs);
        // The sort is stable, so the last of the same character is the latest one.
        self.pairs.sort_by_key(|pair| pair.0);
        self.pairs.dedup_by(|later, earlier| {
            let same = later.0 == earlier.0;
            if same {
                earlier.1 = later.1;
            }
            same
        });
        self.pairs.retain(|pair| pair.1 < MAX_GLYPHS);
        // `set_inverse_trans_unicode`: the first from the space on, else the last.
        self.inverse.clear();
        self.inverse.resize(usize::from(MAX_GLYPHS), 0);
        for &(c, glyph) in &self.pairs {
            let slot = &mut self.inverse[usize::from(glyph)];
            if *slot < 32 {
                *slot = c;
            }
        }
    }

    /// `con_get_unimap`: every character and its glyph.
    pub fn pairs(&self) -> &[(u16, u16)] {
        &self.pairs
    }

    /// `conv_uni_to_pc`.
    pub fn glyph(&self, c: u32) -> Lookup {
        match c {
            0..=0x1f => return Lookup::Nothing,
            0xfeff | 0x200b..=0x200f => return Lookup::Missing,
            _ if c & !u32::from(MAX_GLYPHS - 1) == DIRECT => {
                return Lookup::Glyph((c - DIRECT) as u16);
            }
            _ => {}
        }
        let found = u16::try_from(c)
            .ok()
            .and_then(|c| self.pairs.binary_search_by_key(&c, |pair| pair.0).ok());
        found.map_or(Lookup::Missing, |at| Lookup::Glyph(self.pairs[at].1))
    }

    /// `inverse_translate` for Unicode: the character that `glyph` shows, or 0.
    pub fn character(&self, glyph: u16) -> u32 {
        match self.inverse.get(usize::from(glyph)) {
            Some(&c) => u32::from(c),
            None => u32::from(glyph),
        }
    }

    /// `inverse_translations[charset]`: for each glyph the byte that shows it, or 0.
    pub fn bytes(&self, charset: Charset) -> Vec<u8> {
        let mut inverse = vec![0u8; usize::from(MAX_GLYPHS)];
        for byte in 0..=u8::MAX {
            let Lookup::Glyph(glyph) = self.glyph(u32::from(charset.to_unicode(byte))) else {
                continue;
            };
            let slot = &mut inverse[usize::from(glyph)];
            if *slot < 32 {
                *slot = byte;
            }
        }
        inverse
    }
}
