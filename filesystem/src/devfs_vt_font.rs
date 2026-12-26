// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The ioctls about the font of a VT, its Unicode map, the screen map and the colors.
//!
//! The first two belong to a VT and the last two to all of them.
//!
//! Linux ref: `drivers/tty/vt/vt_ioctl.c` (`vt_k_ioctl`, `vt_io_ioctl`,
//! `vt_compat_ioctl`), `drivers/tty/vt/vt.c` (`con_font_op`),
//! `drivers/tty/vt/consolemap.c`.

use crate::console_tty::COMPAT_VT_IOCTL;
use crate::uaccess::{copy_in, copy_out};
use crate::FsError;
use alloc::vec;
use alloc::vec::Vec;
use narf_console::vt::{self as console, VtFont, VtFontError, VtPalette};

pub(crate) const GIO_SCRNMAP: u32 = 0x4B40;
pub(crate) const PIO_SCRNMAP: u32 = 0x4B41;
pub(crate) const GIO_UNIMAP: u32 = 0x4B66;
pub(crate) const PIO_UNIMAP: u32 = 0x4B67;
pub(crate) const PIO_UNIMAPCLR: u32 = 0x4B68;
pub(crate) const GIO_UNISCRNMAP: u32 = 0x4B69;
pub(crate) const PIO_UNISCRNMAP: u32 = 0x4B6A;
pub(crate) const GIO_CMAP: u32 = 0x4B70;
pub(crate) const PIO_CMAP: u32 = 0x4B71;
pub(crate) const KDFONTOP: u32 = 0x4B72;
/// The ones whose structure has a pointer in it, for an i386 program.
pub(crate) const GIO_UNIMAP32: u32 = GIO_UNIMAP | COMPAT_VT_IOCTL;
const PIO_UNIMAP32: u32 = PIO_UNIMAP | COMPAT_VT_IOCTL;
pub(crate) const KDFONTOP32: u32 = KDFONTOP | COMPAT_VT_IOCTL;

/// `KD_FONT_OP_*`.
const KD_FONT_OP_SET: u32 = 0;
const KD_FONT_OP_GET: u32 = 1;
const KD_FONT_OP_SET_DEFAULT: u32 = 2;
const KD_FONT_OP_COPY: u32 = 3;
const KD_FONT_OP_SET_TALL: u32 = 4;
const KD_FONT_OP_GET_TALL: u32 = 5;
/// `max_font_width`, `max_font_height`, `max_font_glyphs`, and the rows of a glyph for
/// the operations that are not "tall".
const MAX_FONT_WIDTH: u32 = 64;
const MAX_FONT_HEIGHT: u32 = 128;
const MAX_FONT_GLYPHS: u32 = 512;
const DEFAULT_PITCH: u32 = 32;
/// `MAX_FONT_NAME`.
const MAX_FONT_NAME: usize = 32;

/// The ioctl `cmd` on `vt` by a caller with or without [`crate::console_tty::vt_perm`];
/// `ENOTTY` if it is none of these.
pub(crate) fn ioctl(perm: bool, vt: u32, cmd: u32, arg: usize) -> Result<u64, FsError> {
    match cmd {
        KDFONTOP | KDFONTOP32 => return font_op(vt, cmd == KDFONTOP32, arg, perm),
        GIO_UNIMAP | GIO_UNIMAP32 | PIO_UNIMAP | PIO_UNIMAP32 => {
            // `struct unimapdesc { unsigned short entry_ct; struct unipair *entries; }`.
            let (size, at) = if cmd & COMPAT_VT_IOCTL != 0 {
                (8, 4)
            } else {
                (16, 8)
            };
            let mut raw = [0u8; 16];
            // SAFETY: `arg` is the caller's `struct unimapdesc *`.
            unsafe { copy_in(arg, &mut raw[..size])? };
            let count = u16::from_ne_bytes([raw[0], raw[1]]);
            let entries = pointer(&raw[at..size]);
            if cmd & !COMPAT_VT_IOCTL == GIO_UNIMAP {
                if !perm && crate::vt::active_vt() != vt {
                    return Err(FsError::OperationNotPermitted);
                }
                return get_unimap(vt, count, arg, entries);
            }
            if !perm {
                return Err(FsError::OperationNotPermitted);
            }
            return set_unimap(vt, count, entries);
        }
        PIO_CMAP | PIO_SCRNMAP | PIO_UNISCRNMAP | PIO_UNIMAPCLR if !perm => {
            return Err(FsError::OperationNotPermitted);
        }
        PIO_CMAP => {
            let mut raw = [0u8; 48];
            // SAFETY: `arg` is the caller's 16 colors of three bytes.
            unsafe { copy_in(arg, &mut raw)? };
            let mut palette: VtPalette = [[0; 3]; 16];
            for (color, raw) in palette.iter_mut().zip(raw.chunks_exact(3)) {
                color.copy_from_slice(raw);
            }
            (ops(vt)?.set_palette)(&palette);
            console::refresh(crate::vt::active_vt());
        }
        GIO_CMAP => {
            let palette = (ops(vt)?.palette)().ok_or(FsError::NotImplemented)?;
            // SAFETY: the same.
            unsafe { copy_out(arg, palette.as_flattened())? };
        }
        PIO_SCRNMAP => {
            let mut glyphs = [0u8; 256];
            // SAFETY: `arg` is the caller's table of 256 bytes.
            unsafe { copy_in(arg, &mut glyphs)? };
            // `UNI_DIRECT_BASE`: positions in the font.
            console::set_screen_map(&glyphs.map(|glyph| 0xf000 | u16::from(glyph)));
        }
        GIO_SCRNMAP => {
            let active = crate::vt::active_vt();
            let ops = ops(active)?;
            let glyph =
                |c: u16| (ops.glyph)(active, u32::from(c)).and_then(|g| u8::try_from(g).ok());
            let glyphs = console::screen_map().map(|c| glyph(c).unwrap_or(0));
            // SAFETY: the same.
            unsafe { copy_out(arg, &glyphs)? };
        }
        PIO_UNISCRNMAP => {
            let mut raw = [0u8; 512];
            // SAFETY: `arg` is the caller's table of 256 numbers of two bytes.
            unsafe { copy_in(arg, &mut raw)? };
            let mut map = [0u16; 256];
            for (c, raw) in map.iter_mut().zip(raw.chunks_exact(2)) {
                *c = u16::from_ne_bytes([raw[0], raw[1]]);
            }
            console::set_screen_map(&map);
        }
        GIO_UNISCRNMAP => {
            let raw: Vec<u8> = console::screen_map()
                .iter()
                .flat_map(|c| c.to_ne_bytes())
                .collect();
            // SAFETY: the same.
            unsafe { copy_out(arg, &raw)? };
        }
        PIO_UNIMAPCLR => {
            (ops(vt)?.set_map)(vt, None);
        }
        _ => return Err(FsError::Unsupported),
    }
    Ok(0)
}

/// `ENOSYS` without a framebuffer console, as from `dummycon`.
fn ops(vt: u32) -> Result<&'static console::VtFontOps, FsError> {
    console::font_ops(vt).ok_or(FsError::NotImplemented)
}

/// A pointer of the caller's, of four bytes or eight.
fn pointer(raw: &[u8]) -> usize {
    let mut wide = [0u8; 8];
    wide[..raw.len()].copy_from_slice(raw);
    // Both architectures are little-endian.
    usize::from_le_bytes(wide)
}

/// `con_set_unimap`.
fn set_unimap(vt: u32, count: u16, entries: usize) -> Result<u64, FsError> {
    if count == 0 {
        return Ok(0);
    }
    let mut raw = vec![0u8; usize::from(count) * 4];
    // SAFETY: `entries` is the caller's `struct unipair *`, `count` of them.
    unsafe { copy_in(entries, &mut raw)? };
    let pairs: Vec<(u16, u16)> = raw.chunks_exact(4).map(pair).collect();
    if !(ops(vt)?.set_map)(vt, Some(&pairs)) {
        return Err(FsError::InvalidData);
    }
    Ok(0)
}

/// `struct unipair { unsigned short unicode, fontpos; }`.
fn pair(raw: &[u8]) -> (u16, u16) {
    (
        u16::from_ne_bytes([raw[0], raw[1]]),
        u16::from_ne_bytes([raw[2], raw[3]]),
    )
}

/// `con_get_unimap`: up to `count` pairs go to `entries`, and how many there are to the
/// start of the structure at `arg`.
fn get_unimap(vt: u32, count: u16, arg: usize, entries: usize) -> Result<u64, FsError> {
    let pairs = (ops(vt)?.map)(vt).unwrap_or_default();
    let raw: Vec<u8> = pairs
        .iter()
        .take(usize::from(count))
        .flat_map(|&(c, glyph)| [c, glyph])
        .flat_map(u16::to_ne_bytes)
        .collect();
    if !raw.is_empty() {
        // SAFETY: `entries` is the caller's `struct unipair *` with room for `count`.
        unsafe { copy_out(entries, &raw)? };
    }
    let found = pairs.len().min(usize::from(u16::MAX)) as u16;
    // SAFETY: `entry_ct` of the caller's structure.
    unsafe { copy_out(arg, &found.to_ne_bytes())? };
    if found > count {
        return Err(FsError::OutOfMemory);
    }
    Ok(0)
}

/// `struct console_font_op { unsigned int op, flags, width, height, charcount; unsigned
/// char *data; }`, whose flags do nothing any more.
struct FontOp {
    op: u32,
    width: u32,
    height: u32,
    count: u32,
    data: usize,
}

/// `KDFONTOP`, with the structure of an i386 program if `compat`.
fn font_op(vt: u32, compat: bool, arg: usize, perm: bool) -> Result<u64, FsError> {
    let (size, at) = if compat { (24, 20) } else { (32, 24) };
    let mut raw = [0u8; 32];
    // SAFETY: `arg` is the caller's `struct console_font_op *`.
    unsafe { copy_in(arg, &mut raw[..size])? };
    let word = |at: usize| u32::from_ne_bytes([raw[at], raw[at + 1], raw[at + 2], raw[at + 3]]);
    let mut op = FontOp {
        op: word(0),
        width: word(8),
        height: word(12),
        count: word(16),
        data: pointer(&raw[at..size]),
    };
    if !perm && op.op != KD_FONT_OP_GET {
        return Err(FsError::OperationNotPermitted);
    }
    match op.op {
        KD_FONT_OP_SET | KD_FONT_OP_SET_TALL => set_font(vt, &op)?,
        KD_FONT_OP_GET | KD_FONT_OP_GET_TALL => get_font(vt, &mut op)?,
        KD_FONT_OP_SET_DEFAULT => set_named_font(vt, &mut op)?,
        // "was buggy and never really used"
        KD_FONT_OP_COPY => return Err(FsError::InvalidData),
        _ => return Err(FsError::NotImplemented),
    }
    for (at, value) in [(8, op.width), (12, op.height), (16, op.count)] {
        raw[at..at + 4].copy_from_slice(&value.to_ne_bytes());
    }
    // SAFETY: the same structure.
    unsafe { copy_out(arg, &raw[..size])? };
    Ok(0)
}

fn font_error(error: VtFontError) -> FsError {
    match error {
        VtFontError::NoConsole => FsError::NotImplemented,
        VtFontError::Invalid => FsError::InvalidData,
        VtFontError::TooHigh => FsError::NoSpace,
        VtFontError::Unknown => FsError::NotFound,
    }
}

/// The font operations are for a VT in text mode, whoever draws it.
fn text_ops(vt: u32) -> Result<&'static console::VtFontOps, FsError> {
    if crate::vt::kd_mode(vt) != crate::vt::KD_TEXT {
        return Err(FsError::InvalidData);
    }
    ops(vt)
}

/// `con_font_set`.
fn set_font(vt: u32, op: &FontOp) -> Result<(), FsError> {
    let pitch = if op.op == KD_FONT_OP_SET_TALL {
        op.height
    } else {
        DEFAULT_PITCH
    };
    if op.data == 0
        || op.count > MAX_FONT_GLYPHS
        || !(1..=MAX_FONT_WIDTH).contains(&op.width)
        || !(1..=MAX_FONT_HEIGHT).contains(&op.height)
        || pitch < op.height
    {
        return Err(FsError::InvalidData);
    }
    let size = op.width.div_ceil(8) * pitch * op.count;
    let mut font = VtFont {
        width: op.width,
        height: op.height,
        count: op.count,
        pitch,
        data: vec![0u8; size as usize],
    };
    // SAFETY: `data` is the caller's, `size` bytes, at most 512 KiB.
    unsafe { copy_in(op.data, &mut font.data)? };
    (text_ops(vt)?.set_font)(vt, &font).map_err(font_error)?;
    console::refresh(vt);
    Ok(())
}

/// `con_font_get`.
fn get_font(vt: u32, op: &mut FontOp) -> Result<(), FsError> {
    let pitch = if op.op == KD_FONT_OP_GET_TALL {
        op.height
    } else {
        DEFAULT_PITCH
    };
    if pitch > MAX_FONT_HEIGHT {
        return Err(FsError::InvalidData);
    }
    let font = (text_ops(vt)?.font)(vt, pitch).map_err(font_error)?;
    if (op.data != 0 && font.count > op.count) || font.width > op.width || font.height > op.height {
        return Err(FsError::NoSpace);
    }
    (op.width, op.height, op.count) = (font.width, font.height, font.count);
    if op.data != 0 {
        // SAFETY: `data` is the caller's, with room for `count` glyphs.
        unsafe { copy_out(op.data, &font.data)? };
    }
    Ok(())
}

/// `con_font_default`: the font that the caller names, or the one at boot.
fn set_named_font(vt: u32, op: &mut FontOp) -> Result<(), FsError> {
    let mut name = Vec::new();
    while op.data != 0 && name.len() < MAX_FONT_NAME - 1 {
        let mut byte = [0u8; 1];
        // SAFETY: `data` is the caller's `char *`, read up to its end.
        unsafe { copy_in(op.data.wrapping_add(name.len()), &mut byte)? };
        if byte[0] == 0 {
            break;
        }
        name.push(byte[0]);
    }
    let ops = text_ops(vt)?;
    let name = (op.data != 0).then_some(name.as_slice());
    (ops.set_named_font)(vt, name).map_err(font_error)?;
    let font = (ops.font)(vt, MAX_FONT_HEIGHT).map_err(font_error)?;
    (op.width, op.height) = (font.width, font.height);
    console::refresh(vt);
    Ok(())
}
