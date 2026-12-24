// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Copyright (C) 2006-2008 Nokia Corporation.
// Copyright (C) 2006, 2007 University of Szeged, Hungary
// Linux sources for portions of this file:
// - fs/ubifs/compress.c (GPL-2.0-only)
//   Derived work from Linux: https://github.com/torvalds/linux/blob/v7.4-rc7/fs/ubifs/compress.c
//   Original authors: Artem Bityutskiy, Adrian Hunter, Zoltan Sogor
// Modified for NARF (Rust rewrite). 2026-12-15.
// Linux kernel credits: see LICENSES.md.

//! `ubifs_decompress`: data nodes compressed with LZO (`lzo1x`), zlib
//! (the crypto API's `deflate`, a raw deflate stream) or zstd (a zstd
//! frame).

use alloc::vec;
use alloc::vec::Vec;

use narf_filesystem::FsError;

use crate::format::*;

/// The name `ubifs_compr_name` gives a compressor.
pub fn compr_name(t: u16) -> &'static str {
    match t {
        UBIFS_COMPR_NONE => "none",
        UBIFS_COMPR_LZO => "lzo",
        UBIFS_COMPR_ZLIB => "zlib",
        UBIFS_COMPR_ZSTD => "zstd",
        _ => "unknown",
    }
}

/// `ubifs_decompress`: `src` as compressor `compr_type` wrote it, into
/// at most `max_out` bytes.
pub fn decompress(compr_type: u16, src: &[u8], max_out: usize) -> Result<Vec<u8>, FsError> {
    match compr_type {
        UBIFS_COMPR_NONE => {
            if src.len() > max_out {
                return Err(FsError::InvalidData);
            }
            Ok(src.to_vec())
        }
        UBIFS_COMPR_LZO => {
            let mut out = Vec::with_capacity(max_out);
            crate::lzo::lzo1x_decompress(src, &mut out, max_out)?;
            Ok(out)
        }
        UBIFS_COMPR_ZLIB => inflate_raw(src, max_out),
        UBIFS_COMPR_ZSTD => zstd(src, max_out),
        _ => Err(FsError::InvalidData),
    }
}

/// The crypto API's `deflate`: a raw deflate stream (negative window
/// bits), no zlib header.
fn inflate_raw(src: &[u8], max_out: usize) -> Result<Vec<u8>, FsError> {
    use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
    use miniz_oxide::inflate::TINFLStatus;
    let mut out = vec![0u8; max_out];
    // SAFETY: `DecompressorOxide` (miniz_oxide 0.8.9) holds integers, arrays
    // of them, also inside `HuffmanTable`, and the `State` enum, whose `Start`
    // variant is 0, so zero bytes are the value `Default::default()` makes.
    let mut inflater = unsafe { narf_lib::zeroed::zeroed_box::<DecompressorOxide>() };
    let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF;
    let (status, _, n) = decompress(&mut inflater, src, &mut out, 0, flags);
    match status {
        TINFLStatus::Done => {
            out.truncate(n);
            Ok(out)
        }
        _ => Err(FsError::InvalidData),
    }
}

/// The crypto API's `zstd`: one zstd frame.
fn zstd(src: &[u8], max_out: usize) -> Result<Vec<u8>, FsError> {
    use ruzstd::io::Read;
    let mut decoder =
        ruzstd::decoding::StreamingDecoder::new(src).map_err(|_| FsError::InvalidData)?;
    // One byte of room past the limit shows an overrun.
    let mut out = vec![0u8; max_out + 1];
    let mut n = 0;
    loop {
        if n == out.len() {
            return Err(FsError::InvalidData);
        }
        let got = decoder
            .read(&mut out[n..])
            .map_err(|_| FsError::InvalidData)?;
        if got == 0 {
            break;
        }
        n += got;
    }
    if n > max_out {
        return Err(FsError::InvalidData);
    }
    out.truncate(n);
    Ok(out)
}
