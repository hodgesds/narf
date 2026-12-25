// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The fonts of the VTs, the maps of these fonts and the colors, for the ioctls.
//!
//! Linux ref: `drivers/video/fbdev/core/fbcon.c` (`fbcon_do_set_font`),
//! `drivers/tty/vt/consolemap.c`, `drivers/tty/vt/vt.c` (`con_set_cmap`).

use super::{size_allowed, FbConsole, GLOBAL_FB_CONSOLE};
use crate::vt::font::Font;
use crate::vt::unimap::{Lookup, UniMap};
use crate::vt::vc::{Palette, Vc};
use alloc::sync::Arc;
use alloc::vec::Vec;
use narf_console::vt::{VtFont, VtFontError, VtFontOps, VtUniPair};

impl FbConsole {
    /// `fbcon_do_set_font`: a font for VT `vt`, and as many columns and rows as there is
    /// room for if its glyphs have another size. False if there is room for none, or for
    /// too many. Allocates.
    pub(super) fn set_font(&mut self, vt: u32, font: Arc<Font>) -> bool {
        let (cols, rows) = self.grid(&font);
        if !size_allowed(cols, rows) {
            return false;
        }
        let shown = vt == self.vt;
        self.clear_selection(vt);
        let Some(screen) = self.screen_mut(vt) else {
            return false;
        };
        let size = |font: &Font| (font.width(), font.height());
        let resize = size(&font) != size(screen.vc.font());
        screen.vc.set_font(font);
        if resize {
            screen.vc.resize(cols, rows);
        }
        screen.forget_drawn();
        if shown {
            self.progress.margins = Some(0);
        }
        true
    }

    /// `con_set_cmap`: the colors of every VT.
    pub(super) fn set_palette(&mut self, palette: &Palette) {
        self.palette = *palette;
        for screen in self.screens.iter_mut().flatten() {
            screen.vc.set_palette(*palette);
        }
    }
}

/// What `f` finds out about VT `vt`.
pub(super) fn with_vc<T>(vt: u32, f: impl FnOnce(&Vc) -> T) -> Option<T> {
    let console = GLOBAL_FB_CONSOLE.lock();
    let screen = console.as_ref()?.screen(vt)?;
    Some(f(&screen.vc))
}

fn font(vt: u32, pitch: u32) -> Result<VtFont, VtFontError> {
    let font = with_vc(vt, |vc| vc.font().clone()).ok_or(VtFontError::NoConsole)?;
    if font.height() > pitch {
        return Err(VtFontError::TooHigh);
    }
    Ok(VtFont {
        width: font.width(),
        height: font.height(),
        count: font.count(),
        pitch,
        data: font.export(pitch),
    })
}

fn set_font(vt: u32, new: &VtFont) -> Result<(), VtFontError> {
    let font = Font::new(new.width, new.height, new.count, new.pitch, &new.data);
    use_font(vt, font.ok_or(VtFontError::Invalid)?)
}

fn set_named_font(vt: u32, name: Option<&[u8]>) -> Result<(), VtFontError> {
    if name.is_some_and(|name| name != Font::BUILT_IN_NAME) {
        return Err(VtFontError::Unknown);
    }
    use_font(vt, Font::built_in())
}

fn use_font(vt: u32, font: Font) -> Result<(), VtFontError> {
    // Most often it is loaded for one VT after the other: they share it.
    let loaded: Vec<Arc<Font>> = match GLOBAL_FB_CONSOLE.lock().as_ref() {
        Some(c) => {
            let screens = c.screens.iter().flatten();
            screens.map(|screen| screen.vc.font().clone()).collect()
        }
        None => return Err(VtFontError::NoConsole),
    };
    let font = match loaded.iter().find(|other| ***other == font) {
        Some(same) => same.clone(),
        None => Arc::new(font),
    };
    let mut console = GLOBAL_FB_CONSOLE.lock();
    let console = console.as_mut().ok_or(VtFontError::NoConsole)?;
    if console.set_font(vt, font) {
        Ok(())
    } else {
        Err(VtFontError::Invalid)
    }
}

fn set_map(vt: u32, pairs: Option<&[VtUniPair]>) -> bool {
    let mut map = UniMap::default();
    if let Some(pairs) = pairs {
        let Some(old) = with_vc(vt, |vc| vc.map().clone()) else {
            return false;
        };
        map.clone_from(&old);
        map.insert(pairs.iter().copied());
    }
    let map = Arc::new(map);
    let mut console = GLOBAL_FB_CONSOLE.lock();
    match console.as_mut().and_then(|c| c.screen_mut(vt)) {
        Some(screen) => {
            screen.vc.set_map(map);
            true
        }
        None => false,
    }
}

/// `narf_console`'s access to all of it.
pub(super) static FONT_OPS: VtFontOps = VtFontOps {
    font,
    set_font,
    set_named_font,
    map: |vt| with_vc(vt, |vc| vc.map().clone()).map(|map| map.pairs().to_vec()),
    set_map,
    glyph: |vt, c| match with_vc(vt, |vc| vc.map().glyph(c)) {
        Some(Lookup::Glyph(glyph)) => Some(glyph),
        _ => None,
    },
    palette: || GLOBAL_FB_CONSOLE.lock().as_ref().map(|c| c.palette),
    set_palette: |palette| {
        if let Some(c) = GLOBAL_FB_CONSOLE.lock().as_mut() {
            c.set_palette(palette);
        }
    },
};
