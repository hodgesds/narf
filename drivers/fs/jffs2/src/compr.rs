// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2001-2007 Red Hat, Inc.
// Copyright (C) 2004 Ferenc Havasi, Zoltan Sogor, Patrik Kluba, University of Szeged
// Linux sources for portions of this file:
// - fs/jffs2/compr.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/compr.c
// - fs/jffs2/compr_rtime.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/compr_rtime.c
// - fs/jffs2/compr_zlib.c (GPL-2.0-or-later, see fs/jffs2/LICENCE)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/jffs2/compr_zlib.c
//   Original authors: David Woodhouse, Arjan van de Ven, Ferenc Havasi
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! Node data compression (`compr.c`).
//!
//! Each inode node's data is compressed on its own. Linux's default
//! "priority" mode tries the enabled compressors from the highest
//! priority down — zlib (60), then rtime (50) — and keeps the first one
//! that makes the data smaller, storing it uncompressed otherwise. The
//! `compr=` mount option selects `none` or forces `zlib`.
//!
//! LINUX-GAP: LZO and the two rubin compressors are not built (both are
//! off in Linux's default configuration too). A node compressed with
//! one of them reads as `EIO`, which is what Linux prints as "compression
//! type 0x%02x not available".

use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::format::{JFFS2_COMPR_NONE, JFFS2_COMPR_RTIME, JFFS2_COMPR_ZERO, JFFS2_COMPR_ZLIB};

/// `jffs2_compression_mode` as the `compr=` option sets it.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ComprMode {
    /// `JFFS2_COMPR_MODE_PRIORITY`, the default.
    Priority,
    /// `JFFS2_COMPR_MODE_NONE` (`compr=none`).
    None,
    /// `JFFS2_COMPR_MODE_FORCEZLIB` (`compr=zlib`).
    ForceZlib,
}

/// `STREAM_END_SPACE` (`compr_zlib.c`).
const STREAM_END_SPACE: usize = 12;

/// `jffs2_zlib_compress`: deflate at level 3, keep it only when it
/// shrinks the data.
fn zlib_compress(input: &[u8]) -> Option<Vec<u8>> {
    use miniz_oxide::deflate::core::{
        compress_to_output, CompressorOxide, TDEFLFlush, TDEFLStatus,
    };
    use miniz_oxide::DataFormat;
    if input.len() <= STREAM_END_SPACE {
        return None;
    }
    // The compressor's LZ buffers are too big for a kernel stack.
    let mut compressor = Box::<CompressorOxide>::default();
    compressor.set_format_and_level(DataFormat::Zlib, 3);
    let mut out = Vec::new();
    let (status, consumed) = compress_to_output(&mut compressor, input, TDEFLFlush::Finish, |c| {
        out.extend_from_slice(c);
        true
    });
    (status == TDEFLStatus::Done && consumed == input.len() && out.len() < input.len())
        .then_some(out)
}

/// `jffs2_zlib_decompress`. Linux checks for a zlib header, skips it and
/// inflates the raw deflate stream behind it without the Adler-32
/// trailer.
fn zlib_decompress(src: &[u8], dst: &mut [u8]) -> Result<(), ()> {
    use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
    use miniz_oxide::inflate::TINFLStatus;
    if src.len() < 2 || src[0] & 0x0f != 8 || (u16::from(src[0]) << 8 | u16::from(src[1])) % 31 != 0
    {
        return Err(());
    }
    // SAFETY: `DecompressorOxide` (miniz_oxide 0.8.9) holds integers, arrays
    // of them, also inside `HuffmanTable`, and the `State` enum, whose `Start`
    // variant is 0, so zero bytes are the value `Default::default()` makes.
    let mut inflater = unsafe { narf_lib::zeroed::zeroed_box::<DecompressorOxide>() };
    let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let (status, _, _) = decompress(&mut inflater, &src[2..], dst, 0, flags);
    match status {
        TINFLStatus::Done | TINFLStatus::HasMoreOutput | TINFLStatus::NeedsMoreInput => Ok(()),
        _ => Err(()),
    }
}

/// `jffs2_rtime_compress`. May consume only part of the input; returns
/// `(output, consumed)` or `None` when it does not shrink the data.
fn rtime_compress(input: &[u8]) -> Option<(Vec<u8>, usize)> {
    let dstlen = input.len();
    if dstlen < 2 {
        return None;
    }
    let mut positions = [0usize; 256];
    let mut out = Vec::with_capacity(dstlen);
    let mut pos = 0;
    while pos < input.len() && out.len() <= dstlen - 2 {
        let value = input[pos];
        out.push(value);
        pos += 1;
        let mut backpos = positions[value as usize];
        positions[value as usize] = pos;
        let mut runlen = 0u8;
        while backpos < pos && pos < input.len() && input[pos] == input[backpos] && runlen < 255 {
            pos += 1;
            backpos += 1;
            runlen += 1;
        }
        out.push(runlen);
    }
    (out.len() < pos).then_some((out, pos))
}

/// `jffs2_rtime_decompress`.
fn rtime_decompress(src: &[u8], dst: &mut [u8]) -> Result<(), ()> {
    let mut positions = [0usize; 256];
    let mut outpos = 0;
    let mut pos = 0;
    while outpos < dst.len() {
        if pos + 2 > src.len() {
            return Err(());
        }
        let value = src[pos];
        let repeat = src[pos + 1] as usize;
        pos += 2;
        dst[outpos] = value;
        outpos += 1;
        let mut backoffs = positions[value as usize];
        positions[value as usize] = outpos;
        if repeat != 0 {
            if outpos + repeat > dst.len() {
                return Err(());
            }
            for _ in 0..repeat {
                dst[outpos] = dst[backoffs];
                outpos += 1;
                backoffs += 1;
            }
        }
    }
    Ok(())
}

/// `jffs2_compress`: returns `(compression type, payload, input bytes the
/// payload covers)`. The payload covers all of `input` unless rtime
/// stopped early.
pub fn compress(mode: ComprMode, input: &[u8]) -> (u8, Vec<u8>, usize) {
    match mode {
        ComprMode::None => {}
        ComprMode::ForceZlib => {
            if let Some(out) = zlib_compress(input) {
                return (JFFS2_COMPR_ZLIB, out, input.len());
            }
        }
        ComprMode::Priority => {
            if let Some(out) = zlib_compress(input) {
                return (JFFS2_COMPR_ZLIB, out, input.len());
            }
            if let Some((out, consumed)) = rtime_compress(input) {
                return (JFFS2_COMPR_RTIME, out, consumed);
            }
        }
    }
    (JFFS2_COMPR_NONE, input.to_vec(), input.len())
}

/// `jffs2_decompress`: expand `src` into all of `dst`.
pub fn decompress(compr: u8, src: &[u8], dst: &mut [u8]) -> Result<(), ()> {
    match compr {
        JFFS2_COMPR_NONE => {
            if src.len() < dst.len() {
                return Err(());
            }
            dst.copy_from_slice(&src[..dst.len()]);
            Ok(())
        }
        JFFS2_COMPR_ZERO => {
            dst.fill(0);
            Ok(())
        }
        JFFS2_COMPR_ZLIB => zlib_decompress(src, dst),
        JFFS2_COMPR_RTIME => rtime_decompress(src, dst),
        _ => Err(()),
    }
}
