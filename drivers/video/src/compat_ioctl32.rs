// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! The V4L2 requests of the 32-bit ABI
//! (`drivers/media/v4l2-core/v4l2-compat-ioctl32.c`, Linux v7.4).
//!
//! A structure that i386 lays out another way has another size there, so its
//! request has a number of its own. [`translate`] gives the native request,
//! [`get`] makes the native structure of the caller's and [`put`] the caller's of
//! the answer. Everything else has one layout. The structures with a time in them
//! come in two forms: with the 64-bit times of today's C libraries, and with the
//! 32-bit ones of `CONFIG_COMPAT_32BIT_TIME`.
//!
//! Requests that no camera has (`G_FBUF`, `S_FBUF`, `ENUMSTD`, `G_EDID` and
//! `S_EDID`) are ENOTTY under either number.

use super::*;

const SZ_FORMAT32: usize = 204;
const SZ_BUFFER32: usize = 76;
const SZ_BUFFER32_TIME32: usize = 68;
const SZ_INPUT32: usize = 76;
const SZ_EXT_CONTROLS32: usize = 24;
const SZ_EVENT32: usize = 128;
const SZ_EVENT32_TIME32: usize = 120;
const SZ_CREATE_BUFFERS32: usize = 248;

const G_FMT32: u32 = vidioc(IOC_READ_WRITE, 4, SZ_FORMAT32);
const S_FMT32: u32 = vidioc(IOC_READ_WRITE, 5, SZ_FORMAT32);
const TRY_FMT32: u32 = vidioc(IOC_READ_WRITE, 64, SZ_FORMAT32);
const QUERYBUF32: u32 = vidioc(IOC_READ_WRITE, 9, SZ_BUFFER32);
const QBUF32: u32 = vidioc(IOC_READ_WRITE, 15, SZ_BUFFER32);
const DQBUF32: u32 = vidioc(IOC_READ_WRITE, 17, SZ_BUFFER32);
const PREPARE_BUF32: u32 = vidioc(IOC_READ_WRITE, 93, SZ_BUFFER32);
const QUERYBUF32_TIME32: u32 = vidioc(IOC_READ_WRITE, 9, SZ_BUFFER32_TIME32);
const QBUF32_TIME32: u32 = vidioc(IOC_READ_WRITE, 15, SZ_BUFFER32_TIME32);
const DQBUF32_TIME32: u32 = vidioc(IOC_READ_WRITE, 17, SZ_BUFFER32_TIME32);
const PREPARE_BUF32_TIME32: u32 = vidioc(IOC_READ_WRITE, 93, SZ_BUFFER32_TIME32);
const ENUMINPUT32: u32 = vidioc(IOC_READ_WRITE, 26, SZ_INPUT32);
const G_EXT_CTRLS32: u32 = vidioc(IOC_READ_WRITE, 71, SZ_EXT_CONTROLS32);
const S_EXT_CTRLS32: u32 = vidioc(IOC_READ_WRITE, 72, SZ_EXT_CONTROLS32);
const TRY_EXT_CTRLS32: u32 = vidioc(IOC_READ_WRITE, 73, SZ_EXT_CONTROLS32);
const DQEVENT32: u32 = vidioc(IOC_READ, 89, SZ_EVENT32);
const DQEVENT32_TIME32: u32 = vidioc(IOC_READ, 89, SZ_EVENT32_TIME32);
const CREATE_BUFS32: u32 = vidioc(IOC_READ_WRITE, 92, SZ_CREATE_BUFFERS32);

/// `v4l2_compat_translate_cmd`: the native request of what a 32-bit caller asks
/// for as `cmd`, which stays as it is if it has no other layout.
pub(super) fn translate(cmd: u32) -> u32 {
    match cmd {
        G_FMT32 => VIDIOC_G_FMT,
        S_FMT32 => VIDIOC_S_FMT,
        TRY_FMT32 => VIDIOC_TRY_FMT,
        QUERYBUF32 | QUERYBUF32_TIME32 => VIDIOC_QUERYBUF,
        QBUF32 | QBUF32_TIME32 => VIDIOC_QBUF,
        DQBUF32 | DQBUF32_TIME32 => VIDIOC_DQBUF,
        PREPARE_BUF32 | PREPARE_BUF32_TIME32 => VIDIOC_PREPARE_BUF,
        ENUMINPUT32 => VIDIOC_ENUMINPUT,
        G_EXT_CTRLS32 => VIDIOC_G_EXT_CTRLS,
        S_EXT_CTRLS32 => VIDIOC_S_EXT_CTRLS,
        TRY_EXT_CTRLS32 => VIDIOC_TRY_EXT_CTRLS,
        DQEVENT32 | DQEVENT32_TIME32 => VIDIOC_DQEVENT,
        CREATE_BUFS32 => VIDIOC_CREATE_BUFS,
        _ => cmd,
    }
}

/// `v4l2_compat_get_user`: read the structure at `arg` of the request `cmd`,
/// which [`translate`] changed, into the native one `b`, which is all zeros.
/// Answers 0 or an errno, as a request does.
pub(super) fn get(
    ctx: &dyn IoctlContext,
    arg: u64,
    cmd: u32,
    b: &mut [u8],
) -> Result<u64, FsError> {
    match cmd {
        G_FMT32 | S_FMT32 | TRY_FMT32 => return get_format(ctx, arg, b),
        CREATE_BUFS32 => {
            ctx.read(arg, &mut b[..12])?; // index, count, memory
            ctx.read(arg + 220, &mut b[228..236])?; // flags, max_num_buffers
            return get_format(ctx, arg + 12, &mut b[16..16 + SZ_FORMAT]);
        }
        QUERYBUF32 | QBUF32 | DQBUF32 | PREPARE_BUF32 => {
            let mut raw = [0u8; SZ_BUFFER32];
            ctx.read(arg, &mut raw)?;
            b[24..40].copy_from_slice(&raw[20..36]); // timestamp
            get_buffer(&raw[..20], &raw[36..], b);
        }
        QUERYBUF32_TIME32 | QBUF32_TIME32 | DQBUF32_TIME32 | PREPARE_BUF32_TIME32 => {
            let mut raw = [0u8; SZ_BUFFER32_TIME32];
            ctx.read(arg, &mut raw)?;
            wr_i64(b, 24, i64::from(rd_i32(&raw, 20))); // timestamp.tv_sec
            wr_i64(b, 32, i64::from(rd_i32(&raw, 24))); // timestamp.tv_usec
            get_buffer(&raw[..20], &raw[28..], b);
        }
        ENUMINPUT32 => ctx.read(arg, &mut b[..SZ_INPUT32])?,
        G_EXT_CTRLS32 | S_EXT_CTRLS32 | TRY_EXT_CTRLS32 => {
            let mut raw = [0u8; SZ_EXT_CONTROLS32];
            ctx.read(arg, &mut raw)?;
            b[..20].copy_from_slice(&raw[..20]);
            wr_u64(b, 24, u64::from(rd_u32(&raw, 20))); // controls
        }
        _ => {}
    }
    Ok(0)
}

/// `v4l2_compat_put_user`: write the native structure `b` to `arg` as the request
/// `cmd` has it.
pub(super) fn put(ctx: &dyn IoctlContext, arg: u64, cmd: u32, b: &[u8]) -> Result<(), FsError> {
    match cmd {
        G_FMT32 | S_FMT32 | TRY_FMT32 => put_format(ctx, arg, b),
        CREATE_BUFS32 => {
            ctx.write(arg, &b[..12])?;
            // capabilities, flags, max_num_buffers, reserved
            ctx.write(arg + 216, &b[224..SZ_CREATE_BUFFERS])?;
            put_format(ctx, arg + 12, &b[16..16 + SZ_FORMAT])
        }
        QUERYBUF32 | QBUF32 | DQBUF32 | PREPARE_BUF32 => {
            let mut raw = [0u8; SZ_BUFFER32];
            raw[20..36].copy_from_slice(&b[24..40]);
            let (head, rest) = raw.split_at_mut(36);
            put_buffer(b, head, rest);
            ctx.write(arg, &raw)
        }
        QUERYBUF32_TIME32 | QBUF32_TIME32 | DQBUF32_TIME32 | PREPARE_BUF32_TIME32 => {
            let mut raw = [0u8; SZ_BUFFER32_TIME32];
            wr_u32(&mut raw, 20, rd_u64(b, 24) as u32);
            wr_u32(&mut raw, 24, rd_u64(b, 32) as u32);
            let (head, rest) = raw.split_at_mut(28);
            put_buffer(b, head, rest);
            ctx.write(arg, &raw)
        }
        ENUMINPUT32 => ctx.write(arg, &b[..SZ_INPUT32]),
        G_EXT_CTRLS32 | S_EXT_CTRLS32 | TRY_EXT_CTRLS32 => {
            let mut raw = [0u8; SZ_EXT_CONTROLS32];
            raw[..20].copy_from_slice(&b[..20]);
            wr_u32(&mut raw, 20, rd_u64(b, 24) as u32);
            ctx.write(arg, &raw)
        }
        DQEVENT32 => {
            let mut raw = [0u8; SZ_EVENT32];
            put_event(b, &mut raw, 92);
            raw[76..92].copy_from_slice(&b[80..96]); // timestamp
            ctx.write(arg, &raw)
        }
        DQEVENT32_TIME32 => {
            let mut raw = [0u8; SZ_EVENT32_TIME32];
            put_event(b, &mut raw, 84);
            wr_u32(&mut raw, 76, rd_u64(b, 80) as u32); // timestamp.tv_sec
            wr_u32(&mut raw, 80, rd_u64(b, 88) as u32); // timestamp.tv_nsec
            ctx.write(arg, &raw)
        }
        _ => ctx.write(arg, b),
    }
}

/// How much of `v4l2_format.fmt` a format of the buffer type `buf_type` takes.
/// `None` for a type that there is not.
fn format_len(buf_type: u32) -> Option<usize> {
    Some(match buf_type {
        1 | 2 => 48,   // v4l2_pix_format
        3 | 8 => 40,   // v4l2_window32, which no camera looks at
        4 | 5 => 44,   // v4l2_vbi_format
        6 | 7 => 112,  // v4l2_sliced_vbi_format
        9 | 10 => 192, // v4l2_pix_format_mplane
        11 | 12 => 32, // v4l2_sdr_format
        13 | 14 => 20, // v4l2_meta_format
        _ => return None,
    })
}

/// `get_v4l2_format32`: `fmt` follows the type at once there, and eight bytes
/// after the start natively.
fn get_format(ctx: &dyn IoctlContext, arg: u64, b: &mut [u8]) -> Result<u64, FsError> {
    ctx.read(arg, &mut b[..4])?;
    let Some(len) = format_len(rd_u32(b, 0)) else {
        return Ok(errno(EINVAL));
    };
    ctx.read(arg + 4, &mut b[8..8 + len])?;
    Ok(0)
}

/// `put_v4l2_format32`.
fn put_format(ctx: &dyn IoctlContext, arg: u64, b: &[u8]) -> Result<(), FsError> {
    let len = format_len(rd_u32(b, 0)).ok_or(FsError::BadAddress)?;
    ctx.write(arg + 4, &b[8..8 + len])
}

/// The fields of a `v4l2_buffer32` before its timestamp (`head`) and after it
/// (`rest`).
fn get_buffer(head: &[u8], rest: &[u8], b: &mut [u8]) {
    b[..20].copy_from_slice(head); // index, type, bytesused, flags, field
    b[40..64].copy_from_slice(&rest[..24]); // timecode, sequence, memory
    b[64..68].copy_from_slice(&rest[24..28]); // m
    b[72..76].copy_from_slice(&rest[28..32]); // length
    b[80..84].copy_from_slice(&rest[36..40]); // request_fd
}

/// The reverse of [`get_buffer`]. `reserved2` stays 0.
fn put_buffer(b: &[u8], head: &mut [u8], rest: &mut [u8]) {
    head[..20].copy_from_slice(&b[..20]);
    rest[..24].copy_from_slice(&b[40..64]);
    rest[24..28].copy_from_slice(&b[64..68]);
    rest[28..32].copy_from_slice(&b[72..76]);
    rest[36..40].copy_from_slice(&b[80..84]);
}

/// All of a `v4l2_event32` but its timestamp. `id` and `reserved` are at
/// `id_at`.
fn put_event(b: &[u8], raw: &mut [u8], id_at: usize) {
    raw[..4].copy_from_slice(&b[..4]); // type
    raw[4..76].copy_from_slice(&b[8..80]); // u, pending, sequence
    raw[id_at..id_at + 36].copy_from_slice(&b[96..132]); // id, reserved
}
