// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! V4L2 `VIDIOC_*` ioctl surface and MMAP streaming buffers for
//! `/dev/video<N>`.
//!
//! This is the ioctl/mmap half of the camera bridge; the byte-stream
//! `read()` path lives in [`crate::devfs_bridge`]. Together they let real
//! userspace (libv4l / ffmpeg / gstreamer / Chrome) negotiate a format,
//! allocate `V4L2_MEMORY_MMAP` buffers, map them, and queue/dequeue frames.
//!
//! ## What is implemented
//!
//! - `VIDIOC_QUERYCAP` — capabilities (`VIDEO_CAPTURE | STREAMING | ...`).
//! - `VIDIOC_ENUM_FMT` / `ENUM_FRAMESIZES` / `ENUM_FRAMEINTERVALS`.
//! - `VIDIOC_G_FMT` / `S_FMT` / `TRY_FMT` (single-planar capture).
//! - `VIDIOC_REQBUFS` / `QUERYBUF` / `QBUF` / `DQBUF` (MMAP memory).
//! - `VIDIOC_STREAMON` / `STREAMOFF`. When the device carries
//!   [`StreamOps`] (installed by its class driver), STREAMON first
//!   awaits the driver's hardware start — for UVC, the PROBE/COMMIT
//!   negotiation, endpoint configuration, `SET_INTERFACE`, and
//!   capture-pump start — and fails the ioctl if that fails; STREAMOFF
//!   awaits the reverse teardown before resetting local buffer state.
//! - `VIDIOC_G_PARM` / `S_PARM` (capture frame interval). `S_PARM` stores
//!   the requested interval, snapped to the nearest one the current frame
//!   size supports (Linux `uvc_v4l2_set_streamparm()`), and fails with
//!   `EBUSY` while streaming; STREAMON hands it to the class driver, which
//!   requests it in the UVC PROBE (see [`VideoDevice::frame_interval_100ns`]).
//! - `VIDIOC_G_CTRL` / `S_CTRL` / `QUERYCTRL` / `QUERY_EXT_CTRL` /
//!   `QUERYMENU`. Controls carry their V4L2 type: integer, boolean or menu
//!   (power-line frequency, auto exposure), as Linux `uvc_ctrl.c` maps
//!   them; a menu control accepts only the items its mask lists. The control list is
//!   built from the device's real PU/CT descriptors at bind (see
//!   [`crate::uvc::control::supported_controls`]) with ranges read
//!   from the hardware via GET_MIN/GET_MAX/GET_RES/GET_DEF; when the
//!   device carries [`ControlOps`] (installed by its class driver),
//!   G_CTRL/S_CTRL route through them to hardware GET_CUR/SET_CUR
//!   and a failed transfer fails the ioctl instead of echoing a
//!   cached value. Devices with no hooks keep cache-only behaviour.
//! - `VIDIOC_ENUMINPUT` / `G_INPUT` / `S_INPUT`.
//!
//! ## Linux reference (validated against `/usr/src/linux` v7.0.0-rc3)
//!
//! - `include/uapi/linux/videodev2.h` — ioctl numbers and struct layouts.
//! - `include/uapi/asm-generic/ioctl.h` — `_IOC` bit encoding.
//! - `drivers/media/v4l2-core/v4l2-ioctl.c::video_usercopy` — the
//!   copy-in / handle / copy-out flow and `_IOC_SIZE`-bounded copies that
//!   [`dispatch`] mirrors.
//! - `drivers/media/common/videobuf2/videobuf2-core.c` — REQBUFS/QBUF/DQBUF
//!   buffer-state machine; `videobuf2-v4l2.c` — the queue's owner.
//! - `drivers/media/usb/uvc/uvc_v4l2.c` — the UVC capture ioctl semantics.
//!
//! ## Errno fidelity
//!
//! ioctl-level failures return a Linux errno as a negative value cast to
//! `u64` (the syscall return convention), matching the ALSA bridge
//! (`drivers/sound/src/alsa/control.rs`). Genuine user-pointer faults from
//! `ctx.read`/`ctx.write` propagate as [`FsError::BadAddress`] (→ `EFAULT`).
//! All errno numbers below are the `asm-generic` values Linux uses.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;

use core::future::Future;
use core::pin::Pin;

use narf_filesystem::{
    dma_buf::DmaBufVmap, FileOps, FileType, FsError, FsFuture, IoctlContext, MmapLifetime, Mode,
    Stat,
};
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::frame::{alloc_frame_above_min, free_frame, PhysFrame};
use narf_memory::PhysAddr;

use crate::devfs_bridge::VideoDevice;

// ── Linux errno values (asm-generic/errno-base.h, errno.h) ─────────────────

const ENOENT: i64 = 2;
const EINTR: i64 = 4;
const EIO: i64 = 5;
const EAGAIN: i64 = 11;
const EBUSY: i64 = 16;
const EINVAL: i64 = 22;
const ENODEV: i64 = 19;
const ENOTTY: i64 = 25;
const ENOMEM: i64 = 12;
const EACCES: i64 = 13;
const ERANGE: i64 = 34;

/// Encode a negative errno as the `u64` ioctl return value.
#[inline]
fn errno(e: i64) -> u64 {
    (-e) as u64
}

// ── `_IOC` encoding (asm-generic/ioctl.h) ──────────────────────────────────

const IOC_NRBITS: u32 = 8;
const IOC_TYPEBITS: u32 = 8;
const IOC_SIZEBITS: u32 = 14;
const IOC_NRSHIFT: u32 = 0;
const IOC_TYPESHIFT: u32 = IOC_NRSHIFT + IOC_NRBITS;
const IOC_SIZESHIFT: u32 = IOC_TYPESHIFT + IOC_TYPEBITS;
const IOC_DIRSHIFT: u32 = IOC_SIZESHIFT + IOC_SIZEBITS;

/// Direction bits: userspace writes (kernel copies in).
const IOC_WRITE: u32 = 1;
/// Direction bits: userspace reads (kernel copies out).
const IOC_READ: u32 = 2;

#[inline]
fn ioc_type(cmd: u32) -> u32 {
    (cmd >> IOC_TYPESHIFT) & ((1 << IOC_TYPEBITS) - 1)
}
#[inline]
fn ioc_nr(cmd: u32) -> u32 {
    (cmd >> IOC_NRSHIFT) & ((1 << IOC_NRBITS) - 1)
}
#[inline]
fn ioc_size(cmd: u32) -> usize {
    ((cmd >> IOC_SIZESHIFT) & ((1 << IOC_SIZEBITS) - 1)) as usize
}
#[inline]
fn ioc_dir(cmd: u32) -> u32 {
    (cmd >> IOC_DIRSHIFT) & 0x3
}

/// V4L2 ioctl magic: `'V'`.
const V4L2_IOC_MAGIC: u32 = b'V' as u32;

/// Upper bound on a single ioctl's kernel staging buffer. The largest V4L2
/// capture struct is `v4l2_format` at 208 bytes; 256 leaves headroom.
const MAX_IOCTL_BUF: usize = 256;

// ── VIDIOC_* numbers (videodev2.h) ─────────────────────────────────────────

const VIDIOC_QUERYCAP: u32 = 0;
const VIDIOC_ENUM_FMT: u32 = 2;
const VIDIOC_G_FMT: u32 = 4;
const VIDIOC_S_FMT: u32 = 5;
const VIDIOC_REQBUFS: u32 = 8;
const VIDIOC_QUERYBUF: u32 = 9;
const VIDIOC_QBUF: u32 = 15;
const VIDIOC_EXPBUF: u32 = 16;
const VIDIOC_DQBUF: u32 = 17;
const VIDIOC_STREAMON: u32 = 18;
const VIDIOC_STREAMOFF: u32 = 19;
const VIDIOC_G_PARM: u32 = 21;
const VIDIOC_S_PARM: u32 = 22;
const VIDIOC_ENUMINPUT: u32 = 26;
const VIDIOC_G_CTRL: u32 = 27;
const VIDIOC_S_CTRL: u32 = 28;
const VIDIOC_QUERYCTRL: u32 = 36;
const VIDIOC_QUERYMENU: u32 = 37;
const VIDIOC_QUERY_EXT_CTRL: u32 = 103;
const VIDIOC_G_EXT_CTRLS: u32 = 71;
const VIDIOC_S_EXT_CTRLS: u32 = 72;
const VIDIOC_TRY_EXT_CTRLS: u32 = 73;
const VIDIOC_CROPCAP: u32 = 58;
const VIDIOC_G_CROP: u32 = 59;
const VIDIOC_S_CROP: u32 = 60;
const VIDIOC_DQEVENT: u32 = 89;
const VIDIOC_SUBSCRIBE_EVENT: u32 = 90;
const VIDIOC_UNSUBSCRIBE_EVENT: u32 = 91;
const VIDIOC_G_SELECTION: u32 = 94;
const VIDIOC_S_SELECTION: u32 = 95;
const VIDIOC_G_INPUT: u32 = 38;
const VIDIOC_S_INPUT: u32 = 39;
const VIDIOC_TRY_FMT: u32 = 64;
const VIDIOC_ENUM_FRAMESIZES: u32 = 74;
const VIDIOC_ENUM_FRAMEINTERVALS: u32 = 75;

// ── V4L2 enums / flags (videodev2.h) ───────────────────────────────────────

const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
const V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE: u32 = 9;
const V4L2_MEMORY_MMAP: u32 = 1;
const V4L2_MEMORY_USERPTR: u32 = 2;
const V4L2_MEMORY_DMABUF: u32 = 4;
const V4L2_FIELD_NONE: u32 = 1;
const V4L2_COLORSPACE_SRGB: u32 = 8;

const V4L2_CAP_VIDEO_CAPTURE: u32 = 0x0000_0001;
const V4L2_CAP_VIDEO_CAPTURE_MPLANE: u32 = 0x0000_1000;
const V4L2_CAP_READWRITE: u32 = 0x0100_0000;
const V4L2_CAP_STREAMING: u32 = 0x0400_0000;
const V4L2_CAP_EXT_PIX_FORMAT: u32 = 0x0020_0000;
const V4L2_CAP_DEVICE_CAPS: u32 = 0x8000_0000;

const V4L2_FMT_FLAG_COMPRESSED: u32 = 0x0001;

const V4L2_BUF_FLAG_MAPPED: u32 = 0x0000_0001;
const V4L2_BUF_FLAG_QUEUED: u32 = 0x0000_0002;
const V4L2_BUF_FLAG_DONE: u32 = 0x0000_0004;
const V4L2_BUF_FLAG_ERROR: u32 = 0x0000_0040;
const V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC: u32 = 0x0000_2000;

const V4L2_BUF_CAP_SUPPORTS_MMAP: u32 = 1 << 0;
const V4L2_BUF_CAP_SUPPORTS_USERPTR: u32 = 1 << 1;
const V4L2_BUF_CAP_SUPPORTS_DMABUF: u32 = 1 << 2;
const V4L2_BUF_CAP_SUPPORTS_ORPHANED_BUFS: u32 = 1 << 4;

/// `v4l2_captureparm.capability` — `V4L2_CAP_TIMEPERFRAME`.
const V4L2_CAP_TIMEPERFRAME: u32 = 0x1000;

const V4L2_FRMSIZE_TYPE_DISCRETE: u32 = 1;
const V4L2_FRMIVAL_TYPE_DISCRETE: u32 = 1;
const V4L2_FRMIVAL_TYPE_CONTINUOUS: u32 = 2;

const V4L2_INPUT_TYPE_CAMERA: u32 = 2;

const V4L2_CTRL_TYPE_INTEGER: u32 = 1;
const V4L2_CTRL_TYPE_BOOLEAN: u32 = 2;
const V4L2_CTRL_TYPE_MENU: u32 = 3;
const V4L2_CTRL_FLAG_NEXT_CTRL: u32 = 0x8000_0000;
const V4L2_CTRL_FLAG_NEXT_COMPOUND: u32 = 0x4000_0000;
/// `v4l2_queryctrl.flags`: the control cannot be set.
pub const V4L2_CTRL_FLAG_READ_ONLY: u32 = 0x0004;
/// `v4l2_ext_controls.which`: current vs default value set (v4l2-controls.h).
const V4L2_CTRL_WHICH_CUR_VAL: u32 = 0;
const V4L2_CTRL_WHICH_DEF_VAL: u32 = 0x0f00_0000;

// Events (videodev2.h).
const V4L2_EVENT_ALL: u32 = 0;
const V4L2_EVENT_EOS: u32 = 2;
const V4L2_EVENT_CTRL: u32 = 3;
const V4L2_EVENT_CTRL_CH_VALUE: u32 = 1 << 0;
const V4L2_EVENT_SUB_FL_SEND_INITIAL: u32 = 1 << 0;

// Control IDs (v4l2-controls.h): V4L2_CTRL_CLASS_USER | 0x900.
// The full V4L2-ID mapping for every UVC control lives in
// `crate::uvc::control::ControlId::v4l2_id` (the single authority);
// only the IDs the synthetic default table needs are repeated here.
const V4L2_CID_BASE: u32 = 0x0098_0900;
const V4L2_CID_BRIGHTNESS: u32 = V4L2_CID_BASE;
const V4L2_CID_CONTRAST: u32 = V4L2_CID_BASE + 1;
const V4L2_CID_SATURATION: u32 = V4L2_CID_BASE + 2;
const V4L2_CID_GAIN: u32 = V4L2_CID_BASE + 19;

/// Linux `KERNEL_VERSION(a, b, c)` (Makefile): `(a << 16) + (b << 8) + c`.
const fn kernel_version(a: u32, b: u32, c: u32) -> u32 {
    (a << 16) + (b << 8) + c
}
/// `KERNEL_VERSION(7, 0, 0)` — reported in `v4l2_capability.version`.
const V4L2_VERSION: u32 = kernel_version(7, 0, 0);

// FourCCs (videodev2.h `v4l2_fourcc`).
const fn fourcc(a: u8, b: u8, c: u8, d: u8) -> u32 {
    (a as u32) | ((b as u32) << 8) | ((c as u32) << 16) | ((d as u32) << 24)
}
const V4L2_PIX_FMT_YUYV: u32 = fourcc(b'Y', b'U', b'Y', b'V');
const V4L2_PIX_FMT_MJPEG: u32 = fourcc(b'M', b'J', b'P', b'G');
const V4L2_PIX_FMT_NV12: u32 = fourcc(b'N', b'V', b'1', b'2');

/// Page size for buffer backing.
const PAGE: usize = 4096;

/// `O_CLOEXEC` (x86_64 `asm-generic`): `v4l2_exportbuffer.flags` may carry it.
const O_CLOEXEC: u32 = 0o2_000_000;

// ── Struct sizes (64-bit UAPI layout, videodev2.h) ─────────────────────────
//
// These are compile-time guards: if a layout assumption drifts from the
// Linux UAPI the build fails here rather than silently corrupting copies.
// `v4l2_format` / `v4l2_streamparm` carry a 200-byte union; the former rounds
// to 208 because `v4l2_window` (a union member) holds pointers and forces
// 8-byte alignment, pushing `fmt.pix` to offset 8.

const SZ_CAPABILITY: usize = 104;
const SZ_FMTDESC: usize = 64;
const SZ_FORMAT: usize = 208;
const SZ_REQUESTBUFFERS: usize = 20;
const SZ_BUFFER: usize = 88;
const SZ_STREAMPARM: usize = 204;
const SZ_FRMSIZEENUM: usize = 44;
const SZ_FRMIVALENUM: usize = 52;
const SZ_CONTROL: usize = 8;
const SZ_QUERYCTRL: usize = 68;
/// `struct v4l2_querymenu` (packed): id, index, name[32] / s64 value,
/// reserved.
const SZ_QUERYMENU: usize = 44;
/// `struct v4l2_query_ext_ctrl`: id, type, name[32], s64 minimum, maximum,
/// u64 step, s64 default_value, flags, elem_size, elems, nr_of_dims,
/// dims[4], reserved[32].
const SZ_QUERY_EXT_CTRL: usize = 232;
const SZ_INPUT: usize = 80;
/// `v4l2_ext_controls` (64-bit): which/count/error_idx/request_fd/reserved then
/// an 8-byte-aligned `controls` pointer at offset 24.
const SZ_EXT_CONTROLS: usize = 32;
/// `v4l2_ext_control` is `__attribute__((packed))`: id/size/reserved2 + an
/// 8-byte union = 20 bytes, no tail padding.
const SZ_EXT_CONTROL: usize = 20;
/// `v4l2_event` (64-bit): type + (8-aligned) 64-byte `u` at offset 8 + pending/
/// sequence + 16-byte timespec at offset 80 + id + reserved[8].
const SZ_EVENT: usize = 136;
/// `v4l2_event_subscription`: type/id/flags/reserved[5].
const SZ_EVENT_SUBSCRIPTION: usize = 32;
/// `v4l2_cropcap`: type + bounds/defrect `v4l2_rect`(16) + pixelaspect fract(8).
const SZ_CROPCAP: usize = 44;
/// `v4l2_crop`: type + `v4l2_rect`.
const SZ_CROP: usize = 20;
/// `v4l2_selection`: type/target/flags + `v4l2_rect` + reserved[9].
const SZ_SELECTION: usize = 64;
/// `v4l2_exportbuffer`: type/index/plane/flags/fd + reserved[11].
const SZ_EXPORTBUFFER: usize = 64;
/// `v4l2_plane` (64-bit): bytesused/length + 8-byte `m` union + data_offset +
/// reserved[11].
const SZ_PLANE: usize = 64;

const _: () = assert!(SZ_CAPABILITY == 104);
const _: () = assert!(SZ_FMTDESC == 64);
const _: () = assert!(SZ_FORMAT == 208);
const _: () = assert!(SZ_REQUESTBUFFERS == 20);
const _: () = assert!(SZ_BUFFER == 88);
const _: () = assert!(SZ_STREAMPARM == 204);
const _: () = assert!(SZ_FRMSIZEENUM == 44);
const _: () = assert!(SZ_FRMIVALENUM == 52);
const _: () = assert!(SZ_CONTROL == 8);
const _: () = assert!(SZ_QUERYCTRL == 68);
const _: () = assert!(SZ_QUERYMENU == 44);
const _: () = assert!(SZ_QUERY_EXT_CTRL == 232);
const _: () = assert!(SZ_INPUT == 80);
const _: () = assert!(SZ_EXT_CONTROLS == 32);
const _: () = assert!(SZ_EXT_CONTROL == 20);
const _: () = assert!(SZ_EVENT == 136);
const _: () = assert!(SZ_EVENT_SUBSCRIPTION == 32);
const _: () = assert!(SZ_CROPCAP == 44);
const _: () = assert!(SZ_CROP == 20);
const _: () = assert!(SZ_SELECTION == 64);
const _: () = assert!(SZ_EXPORTBUFFER == 64);
const _: () = assert!(SZ_PLANE == 64);

/// Kernel staging-buffer size for a given request number. The dispatcher
/// allocates `max(_IOC_SIZE(cmd), this)` so handlers can index their struct's
/// fixed offsets even if userspace declared a shorter (older-ABI) struct.
fn struct_size(nr: u32) -> usize {
    match nr {
        VIDIOC_QUERYCAP => SZ_CAPABILITY,
        VIDIOC_ENUM_FMT => SZ_FMTDESC,
        VIDIOC_G_FMT | VIDIOC_S_FMT | VIDIOC_TRY_FMT => SZ_FORMAT,
        VIDIOC_REQBUFS => SZ_REQUESTBUFFERS,
        VIDIOC_QUERYBUF | VIDIOC_QBUF | VIDIOC_DQBUF => SZ_BUFFER,
        VIDIOC_EXPBUF => SZ_EXPORTBUFFER,
        VIDIOC_STREAMON | VIDIOC_STREAMOFF | VIDIOC_G_INPUT | VIDIOC_S_INPUT => 4,
        VIDIOC_G_PARM | VIDIOC_S_PARM => SZ_STREAMPARM,
        VIDIOC_G_CTRL | VIDIOC_S_CTRL => SZ_CONTROL,
        VIDIOC_QUERYCTRL => SZ_QUERYCTRL,
        VIDIOC_QUERYMENU => SZ_QUERYMENU,
        VIDIOC_QUERY_EXT_CTRL => SZ_QUERY_EXT_CTRL,
        VIDIOC_G_EXT_CTRLS | VIDIOC_S_EXT_CTRLS | VIDIOC_TRY_EXT_CTRLS => SZ_EXT_CONTROLS,
        VIDIOC_DQEVENT => SZ_EVENT,
        VIDIOC_SUBSCRIBE_EVENT | VIDIOC_UNSUBSCRIBE_EVENT => SZ_EVENT_SUBSCRIPTION,
        VIDIOC_CROPCAP => SZ_CROPCAP,
        VIDIOC_G_CROP | VIDIOC_S_CROP => SZ_CROP,
        VIDIOC_G_SELECTION | VIDIOC_S_SELECTION => SZ_SELECTION,
        VIDIOC_ENUMINPUT => SZ_INPUT,
        VIDIOC_ENUM_FRAMESIZES => SZ_FRMSIZEENUM,
        VIDIOC_ENUM_FRAMEINTERVALS => SZ_FRMIVALENUM,
        _ => 0,
    }
}

// ── Native-endian field accessors ──────────────────────────────────────────
//
// Userspace and kernel share the host arch, so V4L2 structs are native-endian
// (matching Linux, which copies them verbatim).

#[inline]
fn rd_u32(b: &[u8], o: usize) -> u32 {
    u32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
fn wr_u32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_ne_bytes());
}
#[inline]
fn wr_i32(b: &mut [u8], o: usize, v: i32) {
    b[o..o + 4].copy_from_slice(&v.to_ne_bytes());
}
#[inline]
fn wr_u64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_ne_bytes());
}
#[inline]
fn rd_i32(b: &[u8], o: usize) -> i32 {
    i32::from_ne_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
#[inline]
fn wr_i64(b: &mut [u8], o: usize, v: i64) {
    b[o..o + 8].copy_from_slice(&v.to_ne_bytes());
}

#[inline]
fn rd_u64(b: &[u8], o: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[o..o + 8]);
    u64::from_ne_bytes(a)
}
/// Write a NUL-terminated, NUL-padded fixed-width C string.
fn wr_cstr(b: &mut [u8], o: usize, cap: usize, s: &str) {
    for i in 0..cap {
        b[o + i] = 0;
    }
    let bytes = s.as_bytes();
    let n = bytes.len().min(cap - 1);
    b[o..o + n].copy_from_slice(&bytes[..n]);
}

// ── Device state types (embedded in VideoDevice) ───────────────────────────

/// Negotiated single-planar capture format (`v4l2_pix_format`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PixFormat {
    pub width: u32,
    pub height: u32,
    pub fourcc: u32,
}

impl PixFormat {
    /// Bytes per image line, 0 for compressed formats (`v4l2_pix_format`).
    pub fn bytesperline(&self) -> u32 {
        match self.fourcc {
            V4L2_PIX_FMT_YUYV => self.width * 2,
            V4L2_PIX_FMT_NV12 => self.width,
            _ => 0, // MJPEG and other compressed formats
        }
    }

    /// Maximum image size in bytes (`v4l2_pix_format.sizeimage`).
    ///
    /// 2 bytes a pixel for a compressed format; `image_size` also looks at
    /// what the camera says. No frame is longer than [`MAX_FRAME_BYTES`].
    ///
    /// [`MAX_FRAME_BYTES`]: crate::uvc::MAX_FRAME_BYTES
    pub fn sizeimage(&self) -> u32 {
        let pixels = u64::from(self.width) * u64::from(self.height);
        let bytes = match self.fourcc {
            V4L2_PIX_FMT_NV12 => pixels.saturating_mul(3) / 2,
            _ => pixels.saturating_mul(2),
        };
        bytes.min(u64::from(crate::uvc::MAX_FRAME_BYTES)) as u32
    }
}

/// A supported discrete resolution plus its frame intervals (seconds/frame).
#[derive(Clone, Debug)]
pub struct FrameSize {
    pub width: u32,
    pub height: u32,
    /// The most bytes the camera says a frame has, 0 if it does not (UVC
    /// `dwMaxVideoFrameBufferSize`).
    pub max_frame_bytes: u32,
    /// `(numerator, denominator)` seconds-per-frame, e.g. `(1, 30)` = 30 fps.
    /// For a continuous range this holds just the frame's default.
    pub intervals: Vec<(u32, u32)>,
    /// A continuous interval range, `(min, max, step)` in 100 ns units (UVC
    /// `bFrameIntervalType` 0). `None` for a discrete list.
    pub continuous: Option<(u32, u32, u32)>,
}

/// A supported pixel format for `VIDIOC_ENUM_FMT`.
#[derive(Clone, Debug)]
pub struct FmtEntry {
    pub fourcc: u32,
    pub description: String,
    pub compressed: bool,
    pub sizes: Vec<FrameSize>,
}

/// A controllable parameter (`v4l2_queryctrl` + current value).
#[derive(Copy, Clone, Debug)]
pub struct ControlState {
    pub id: u32,
    pub name: &'static str,
    /// `v4l2_ctrl_type`: integer (1), boolean (2) or menu (3).
    pub ctrl_type: u32,
    /// `v4l2_queryctrl.flags` (e.g. [`V4L2_CTRL_FLAG_READ_ONLY`]).
    pub flags: u32,
    pub min: i32,
    pub max: i32,
    pub step: i32,
    pub default: i32,
    pub value: i32,
    /// Menu controls: bit *i* set when item *i* is usable (Linux
    /// `uvc_control_mapping::menu_mask`). 0 for other types.
    pub menu_mask: u64,
    /// Menu controls: item names indexed by value. Empty for other types.
    pub menu: &'static [&'static str],
}

impl ControlState {
    /// An integer control with no flags.
    pub const fn integer(
        id: u32,
        name: &'static str,
        min: i32,
        max: i32,
        step: i32,
        default: i32,
        value: i32,
    ) -> Self {
        ControlState {
            id,
            name,
            ctrl_type: V4L2_CTRL_TYPE_INTEGER,
            flags: 0,
            min,
            max,
            step,
            default,
            value,
            menu_mask: 0,
            menu: &[],
        }
    }

    /// Validate a value an application sets, as the V4L2 control core
    /// (`v4l2-ctrls-core.c` `std_validate()`) and Linux `uvc_ctrl_set()`
    /// do: integers are clamped into `[min, max]` and snapped to `step`,
    /// booleans to 0/1; a menu value outside `[min, max]` fails `ERANGE`
    /// and one whose item the mask leaves out fails `EINVAL`. `Err`
    /// carries the positive errno.
    pub fn validate(&self, value: i32) -> Result<i32, i64> {
        match self.ctrl_type {
            V4L2_CTRL_TYPE_MENU => {
                if value < self.min || value > self.max {
                    return Err(ERANGE);
                }
                if !(0..64).contains(&value) || self.menu_mask & (1u64 << value) == 0 {
                    return Err(EINVAL);
                }
                Ok(value)
            }
            V4L2_CTRL_TYPE_BOOLEAN => Ok(i32::from(value != 0)),
            _ => {
                let mut v = value.clamp(self.min, self.max);
                if self.step > 1 {
                    v -= (v - self.min) % self.step;
                }
                Ok(v)
            }
        }
    }

    /// The name of menu item `index`, when the control is a menu that
    /// offers it.
    pub fn menu_item(&self, index: u32) -> Option<&'static str> {
        if self.ctrl_type != V4L2_CTRL_TYPE_MENU
            || index >= 64
            || (index as i32) < self.min
            || (index as i32) > self.max
            || self.menu_mask & (1u64 << index) == 0
        {
            return None;
        }
        self.menu.get(index as usize).copied()
    }
}

/// Future returned by a [`StreamOps`] hook. `Err` carries the positive
/// Linux errno the ioctl fails with (e.g. `EIO` when the device rejects
/// or cannot complete the streaming negotiation).
pub type StreamHookFuture = Pin<Box<dyn Future<Output = Result<(), i64>> + Send>>;

/// Hardware streaming hooks for a video device, installed by the class
/// driver that owns the hardware (e.g. the USB Video Class driver in
/// `narf-drivers-usb`) via
/// [`crate::devfs_bridge::set_stream_ops`].
///
/// The contract (see `drivers/usb/specification/spec.md` §3):
///
/// - `start` runs the full device streaming negotiation for the format
///   most recently committed by `VIDIOC_S_FMT` — for UVC: VS
///   PROBE/COMMIT, endpoint configuration, `SET_INTERFACE` to the
///   negotiated alternate setting, and capture-pump start. It is
///   awaited by `VIDIOC_STREAMON` *before* the device is marked
///   streaming; an `Err` fails the ioctl and the device stays
///   non-streaming (no silent black stream).
/// - `stop` reverses `start`: it requests the capture pump to stop and
///   releases the streaming alternate setting. It is awaited by
///   `VIDIOC_STREAMOFF` before the local buffer state is reset, and by
///   the last close of the streaming open; its result is ignored
///   (stream-off always completes locally).
///
/// Devices with no hooks keep the historical local-state-only
/// behaviour (synthetic/fixture nodes fed through `push_frame`).
#[derive(Copy, Clone, Debug)]
pub struct StreamOps {
    pub start: fn(node: usize, format: PixFormat) -> StreamHookFuture,
    pub stop: fn(node: usize) -> StreamHookFuture,
}

/// Future returned by a [`ControlOps`] hook. `Ok` carries the
/// device-confirmed value; `Err` carries the positive Linux errno
/// the ioctl fails with (e.g. `EIO` when the device rejects or
/// cannot complete the control transfer).
pub type ControlHookFuture = Pin<Box<dyn Future<Output = Result<i32, i64>> + Send>>;

/// Hardware control hooks for a video device, installed by the class
/// driver that owns the hardware (e.g. the USB Video Class driver in
/// `narf-drivers-usb`) via
/// [`crate::devfs_bridge::set_control_ops`], alongside the
/// descriptor-built control list installed via
/// [`crate::devfs_bridge::set_controls`].
///
/// The contract:
///
/// - `get` issues a UVC GET_CUR for the control with V4L2 id `id`
///   (routed through `uvc::control::route_control` to the owning
///   Processing Unit / Camera Terminal) and returns the
///   device-reported value. It is awaited by `VIDIOC_G_CTRL` and
///   `VIDIOC_G_EXT_CTRLS` *before* the cached value is reported;
///   an `Err` fails the ioctl with that errno and the cache is left
///   untouched.
/// - `set` clamps `value` into the descriptor-reported range first
///   (the V4L2 layer does that before calling), issues a UVC
///   SET_CUR, and returns the device-confirmed value. It is awaited
///   by `VIDIOC_S_CTRL` / `VIDIOC_S_EXT_CTRLS`; an `Err` fails the
///   ioctl and the cache is left untouched — a failed SET_CUR must
///   never echo a value the hardware never took (that silent lie is
///   what #809 removes).
///
/// Devices with no hooks keep the historical cache-only behaviour
/// (synthetic/fixture nodes with no hardware behind them).
#[derive(Copy, Clone, Debug)]
pub struct ControlOps {
    pub get: fn(node: usize, id: u32) -> ControlHookFuture,
    pub set: fn(node: usize, id: u32, value: i32) -> ControlHookFuture,
}

/// One queued V4L2 event: its type, matching id, running sequence, and the
/// 64-byte `u` payload already laid out for copy-out.
#[derive(Clone, Debug)]
struct EventRecord {
    ev_type: u32,
    id: u32,
    seq: u32,
    payload: [u8; 64],
}

/// Per-open-file event state (`VIDIOC_SUBSCRIBE_EVENT`/`DQEVENT`). Each open
/// file descriptor owns one of these (minted by
/// [`crate::devfs_bridge::VideoFile::open_instance_checked`]), matching Linux's
/// per-`v4l2_fh` event queues.
#[derive(Debug, Default)]
pub struct FdEvents {
    /// Active subscriptions as `(type, id)`.
    subs: Vec<(u32, u32)>,
    /// Pending events, oldest first: at most one of each subscription
    /// (`v4l2_event_subscribe` with no `elems`).
    queue: VecDeque<EventRecord>,
    /// Monotonic per-fd event sequence.
    seq: u32,
}

impl FdEvents {
    pub fn new() -> Self {
        Self::default()
    }

    /// `true` when at least one event is queued (drives `POLL_PRI`).
    pub fn has_events(&self) -> bool {
        !self.queue.is_empty()
    }

    fn subscribed(&self, ev_type: u32, id: u32) -> bool {
        // CTRL subscriptions are per-control-id; others match on type alone.
        self.subs
            .iter()
            .any(|&(t, i)| t == ev_type && (t != V4L2_EVENT_CTRL || i == id))
    }

    /// `__v4l2_event_queue_fh`: a new event takes the place of the one of its
    /// subscription that nobody has read, which for a control hands on what
    /// had changed (`v4l2_ctrl_replace`).
    fn enqueue(&mut self, ev_type: u32, id: u32, mut payload: [u8; 64]) {
        if !self.subscribed(ev_type, id) {
            return;
        }
        let mut pending = self.queue.iter();
        if let Some(at) = pending.position(|ev| ev.ev_type == ev_type && ev.id == id) {
            let unread = self.queue.remove(at);
            if let Some(unread) = unread.filter(|_| ev_type == V4L2_EVENT_CTRL) {
                let changes = rd_u32(&payload, 0) | rd_u32(&unread.payload, 0);
                wr_u32(&mut payload, 0, changes);
            }
        }
        let seq = self.seq;
        self.seq = self.seq.wrapping_add(1);
        self.queue.push_back(EventRecord {
            ev_type,
            id,
            seq,
            payload,
        });
    }
}

/// Queue state of one MMAP buffer (`videobuf2-core.c`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QState {
    /// Owned by userspace (`DQBUF`'d or freshly `REQBUFS`'d).
    Dequeued,
    /// Handed to the driver (`QBUF`'d), awaiting capture.
    Queued,
    /// Filled by the driver, awaiting `DQBUF`.
    Done,
}

/// One `V4L2_MEMORY_MMAP` capture buffer, backing a user mapping.
#[derive(Debug)]
pub struct V4l2Buffer {
    /// Physical frames backing this buffer, in order: those of `own`, or the
    /// exporter's of `import`. Empty for a USERPTR buffer and for a dma-buf
    /// that its exporter writes.
    pub frames: Vec<PhysFrame>,
    /// Usable byte length (page-rounded `sizeimage`).
    pub length: u32,
    /// `mmap()` offset cookie reported in `v4l2_buffer.m.offset`.
    pub mmap_offset: u32,
    /// Bytes filled by the last capture into this buffer.
    pub bytesused: u32,
    /// Capture sequence number stamped when the buffer is filled.
    pub sequence: u32,
    /// Monotonic capture timestamp in nanoseconds, stamped when filled.
    pub timestamp_ns: u64,
    /// Queue state.
    pub state: QState,
    /// Memory model: `V4L2_MEMORY_MMAP` / `USERPTR` / `DMABUF`.
    pub memory: u32,
    /// The memory of an MMAP buffer.
    pub own: Option<Arc<PoolFrames>>,
    /// USERPTR target address supplied at `QBUF` (0 otherwise).
    pub userptr: u64,
    /// USERPTR capture staging: the pump copies here (it runs outside the
    /// caller's address space); `DQBUF` copies this to `userptr` via `ctx`.
    /// `QBUF` makes room for `length` bytes, as the pump fills it with the
    /// device locked and cannot, and `DQBUF` takes it away.
    pub staged: Vec<u8>,
    /// The dma-buf that a DMABUF buffer captures into.
    import: Option<Import>,
    /// The last frame did not get into the buffer (`VB2_BUF_STATE_ERROR`).
    failed: bool,
}

/// The memory of one MMAP buffer (vb2's `plane.mem_priv`). It goes with its
/// last user, be that the pool, a mapping or an exported dma-buf.
#[derive(Debug)]
pub struct PoolFrames(Vec<PhysFrame>);

impl PoolFrames {
    /// `pages` zeroed pages.
    fn alloc(pages: usize) -> Option<Arc<Self>> {
        let mut pool = Self(Vec::with_capacity(pages));
        for _ in 0..pages {
            let frame = alloc_frame_above_min().ok()?;
            // SAFETY: the frame is new and nobody else's; its direct-map
            // pointer is a writable kernel VA for the whole page.
            unsafe {
                core::ptr::write_bytes(frame.start_address().kernel_mut_ptr::<u8>(), 0, PAGE);
            }
            pool.0.push(frame);
        }
        Some(Arc::new(pool))
    }
}

impl Drop for PoolFrames {
    fn drop(&mut self) {
        for frame in self.0.drain(..) {
            free_frame(frame);
        }
    }
}

/// A dma-buf that a buffer captures into (vb2's `plane.dbuf`). Its frames are
/// its exporter's, and neither go nor move while this is held: `_lifetime` is
/// the owner of a mapping that is never published. Not to be dropped under the
/// device lock, as the exporter may have more to do then.
struct Import {
    _file: Arc<dyn FileOps>,
    _lifetime: Option<Arc<dyn MmapLifetime>>,
    /// How to write it, where that is the exporter's to do.
    map: Option<Arc<dyn DmaBufVmap>>,
}

impl core::fmt::Debug for Import {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Import").finish_non_exhaustive()
    }
}

/// `__prepare_dmabuf`: the first `len` bytes of the dma-buf `file` for the
/// capture copy to write, as `vb2_vmalloc_map_dmabuf` maps them: through the
/// exporter where it has a way of its own, otherwise as the frames returned.
/// `None` for a file of another kind, one that is too short, and one whose
/// memory the kernel cannot write.
async fn import_dmabuf(file: Arc<dyn FileOps>, len: usize) -> Option<(Vec<PhysFrame>, Import)> {
    if !narf_filesystem::dma_buf::is_dma_buf_file(&*file) {
        return None;
    }
    let map = match file.dma_buf_vmap() {
        Some(_) if file.stat().size < len as u64 => return None,
        Some(map) => Some(map.await.ok()?),
        None => None,
    };
    let mut frames = Vec::new();
    let mut lifetime = None;
    if map.is_none() {
        let backing = file.mmap_backing(0, len.div_ceil(PAGE) * PAGE).ok()?;
        for addr in backing.frames {
            let addr = PhysAddr::new(addr);
            if !narf_memory::frame::is_system_ram(addr) {
                return None;
            }
            frames.push(PhysFrame::containing(addr));
        }
        lifetime = backing.lifetime;
    }
    let import = Import {
        _file: file,
        _lifetime: lifetime,
        map,
    };
    Some((frames, import))
}

impl V4l2Buffer {
    /// `vb2_buffer_in_use`: whether anybody but the pool uses the memory.
    fn mapped(&self) -> bool {
        self.own
            .as_ref()
            .is_some_and(|own| Arc::strong_count(own) > 1)
    }

    /// Record a captured frame. For frame-backed buffers (MMAP / imported
    /// DMABUF) copy straight into the physical frames, unless the dma-buf's
    /// exporter does it; for USERPTR stage the bytes until `DQBUF` can write
    /// them into the caller's address space. Returns the number of bytes
    /// recorded (`bytesused`), or `None` if the exporter could not write them.
    fn fill(&mut self, data: &[u8]) -> Option<u32> {
        let total = data.len().min(self.length as usize);
        if let Some(map) = self.import.as_ref().and_then(|import| import.map.as_ref()) {
            return map.write(0, &data[..total]).ok().map(|()| total as u32);
        }
        if self.frames.is_empty() {
            // USERPTR: stage for a later `ctx.write` at DQBUF time.
            self.staged.clear();
            if self.staged.capacity() < total {
                return None;
            }
            self.staged.extend_from_slice(&data[..total]);
            return Some(total as u32);
        }
        let mut remaining = total;
        let mut src = 0usize;
        for frame in &self.frames {
            if remaining == 0 {
                break;
            }
            let n = remaining.min(PAGE);
            let dst = frame.start_address().kernel_mut_ptr::<u8>();
            // SAFETY: `frame` is a 4 KiB frame backing this buffer; its
            // direct-map pointer is a valid, writable kernel VA for the whole
            // page, and `n <= PAGE`. Source and destination do not overlap.
            unsafe {
                core::ptr::copy_nonoverlapping(data[src..].as_ptr(), dst, n);
            }
            src += n;
            remaining -= n;
        }
        Some(total as u32)
    }
}

// ── Default device capabilities ────────────────────────────────────────────

/// Default format table for a camera that has not published real descriptors
/// yet: YUYV 640×480 / 1280×720 and MJPEG 1280×720 / 1920×1080, all at 30 fps.
pub fn default_formats() -> Vec<FmtEntry> {
    vec![
        FmtEntry {
            fourcc: V4L2_PIX_FMT_YUYV,
            description: String::from("YUYV 4:2:2"),
            compressed: false,
            sizes: vec![
                FrameSize {
                    width: 640,
                    height: 480,
                    max_frame_bytes: 0,
                    intervals: vec![(1, 30), (1, 15)],
                    continuous: None,
                },
                FrameSize {
                    width: 1280,
                    height: 720,
                    max_frame_bytes: 0,
                    intervals: vec![(1, 30)],
                    continuous: None,
                },
            ],
        },
        FmtEntry {
            fourcc: V4L2_PIX_FMT_MJPEG,
            description: String::from("Motion-JPEG"),
            compressed: true,
            sizes: vec![
                FrameSize {
                    width: 1280,
                    height: 720,
                    max_frame_bytes: 0,
                    intervals: vec![(1, 30)],
                    continuous: None,
                },
                FrameSize {
                    width: 1920,
                    height: 1080,
                    max_frame_bytes: 0,
                    intervals: vec![(1, 30)],
                    continuous: None,
                },
            ],
        },
    ]
}

/// Default user controls (brightness/contrast/saturation/gain).
pub fn default_controls() -> Vec<ControlState> {
    vec![
        ControlState::integer(V4L2_CID_BRIGHTNESS, "Brightness", -64, 64, 1, 0, 0),
        ControlState::integer(V4L2_CID_CONTRAST, "Contrast", 0, 64, 1, 32, 32),
        ControlState::integer(V4L2_CID_SATURATION, "Saturation", 0, 128, 1, 64, 64),
        ControlState::integer(V4L2_CID_GAIN, "Gain", 0, 100, 1, 0, 0),
    ]
}

/// Initial format: first size of the first default format (YUYV 640×480).
pub fn default_pix_format() -> PixFormat {
    PixFormat {
        width: 640,
        height: 480,
        fourcc: V4L2_PIX_FMT_YUYV,
    }
}

/// Map a UVC `PixelFmt` to `(fourcc, description, compressed)`, or `None` for
/// formats with no V4L2 fourcc we expose.
fn pixelfmt_fourcc(p: crate::uvc::PixelFmt) -> Option<(u32, &'static str, bool)> {
    use crate::uvc::PixelFmt;
    // The fourcc itself comes from the shared codec, which the loadable
    // uvcvideo.ko uses to map a committed format back to UVC indices.
    let shared = p.v4l2_fourcc()?;
    let entry = match p {
        PixelFmt::Yuyv => (V4L2_PIX_FMT_YUYV, "YUYV 4:2:2", false),
        PixelFmt::Nv12 => (V4L2_PIX_FMT_NV12, "NV12 4:2:0", false),
        PixelFmt::Mjpeg => (V4L2_PIX_FMT_MJPEG, "Motion-JPEG", true),
        PixelFmt::FrameBased => (fourcc(b'H', b'2', b'6', b'4'), "H.264", true),
        // Stream-based transports have no V4L2 fourcc (#2524,
        // Linux parity): Linux `uvc_parse_format()`
        // (`drivers/media/usb/uvc/uvc_driver.c`) rejects
        // `UVC_VS_FORMAT_MPEG2TS` and `UVC_VS_FORMAT_STREAM_BASED`
        // as "Not supported yet", and its GUID table
        // (`drivers/media/common/uvc.c` `uvc_fmts[]`) has no MPEG
        // entry — there is no MPEG-2 TS GUID to qualify on, so the
        // blanket 'MPEG' mapping #2503 added is removed rather than
        // GUID-qualified. The GUID is retained on `StreamFormat`
        // (`guid_format`) for when Linux supports these formats.
        PixelFmt::StreamBased => return None,
        PixelFmt::Unknown => return None,
    };
    debug_assert_eq!(entry.0, shared);
    Some((shared, entry.1, entry.2))
}

fn gcd(a: u32, b: u32) -> u32 {
    if b == 0 {
        a.max(1)
    } else {
        gcd(b, a % b)
    }
}

/// Convert a UVC frame interval (100 ns units per frame) to a V4L2
/// `(numerator, denominator)` seconds-per-frame fraction, simplified the way
/// Linux reports it: `uvc_v4l2.c` passes `interval / 10_000_000` through
/// `v4l2_simplify_fraction(…, 8, 333)`, a continued-fraction approximation
/// that turns 333333/10000000 into 1/30. 0 → 30 fps.
fn interval_to_fract(interval_100ns: u32) -> (u32, u32) {
    if interval_100ns == 0 {
        return (1, 30);
    }
    simplify_fraction(interval_100ns, 10_000_000, 8, 333)
}

/// Linux `v4l2_simplify_fraction()` (`v4l2-common.c`): expand
/// `numerator / denominator` as a continued fraction of at most `n_terms`
/// terms, stopping at the first term of `threshold` or more, and fold it
/// back into a fraction.
fn simplify_fraction(
    numerator: u32,
    denominator: u32,
    n_terms: usize,
    threshold: u32,
) -> (u32, u32) {
    let mut an = [0u32; 8];
    let n_terms = n_terms.min(an.len());
    let (mut x, mut y) = (numerator, denominator);
    let mut n = 0;
    while n < n_terms && y != 0 {
        an[n] = x / y;
        if an[n] >= threshold {
            if n < 2 {
                n += 1;
            }
            break;
        }
        let r = x - an[n] * y;
        x = y;
        y = r;
        n += 1;
    }
    // Expand the continued fraction back to an integer fraction.
    let (mut x, mut y) = (0u32, 1u32);
    for &term in an[..n].iter().rev() {
        let r = y;
        y = term.wrapping_mul(y).wrapping_add(x);
        x = r;
    }
    if x == 0 {
        // Degenerate (denominator 0): keep the exact gcd-reduced form.
        let g = gcd(numerator, denominator);
        return (numerator / g, denominator / g);
    }
    (y, x)
}

/// A `(numerator, denominator)` seconds-per-frame fraction in 100 ns units,
/// rounded to the nearest unit (Linux `v4l2_fraction_to_interval()`
/// truncates; rounding keeps 1/30 at 333333 either way). 0 for a zero
/// fraction, which `VIDIOC_S_PARM` takes as a request for the default
/// rate; saturates at `u32::MAX`.
pub fn fract_to_interval(numerator: u32, denominator: u32) -> u32 {
    if numerator == 0 || denominator == 0 {
        return 0;
    }
    let den = u64::from(denominator);
    let v = (u64::from(numerator) * 10_000_000 + den / 2) / den;
    v.clamp(1, u64::from(u32::MAX)) as u32
}

/// The frame interval used when the application never set one: 30 fps,
/// the rate the built-in driver has always requested.
pub const DEFAULT_FRAME_INTERVAL: u32 = 333_333;

/// The interval a frame size supports nearest `want` (100 ns units), as
/// `(interval, (numerator, denominator))` — Linux
/// `uvc_try_frame_interval()`: a discrete list answers its closest entry
/// (the later one on a tie, as Linux's walk does; reported with that
/// entry's own fraction), a continuous range clamps
/// `want` into it and rounds to the nearest step. `want` 0 asks for
/// [`DEFAULT_FRAME_INTERVAL`].
pub fn nearest_frame_interval(size: &FrameSize, want: u32) -> (u32, (u32, u32)) {
    let want = if want == 0 {
        DEFAULT_FRAME_INTERVAL
    } else {
        want
    };
    if let Some((min, max, step)) = size.continuous {
        let clamped = want.clamp(min, max);
        let snapped = if step == 0 {
            clamped
        } else {
            let steps = (u64::from(clamped - min) + u64::from(step) / 2) / u64::from(step);
            (u64::from(min) + steps * u64::from(step)).min(u64::from(max)) as u32
        };
        return (snapped, interval_to_fract(snapped));
    }
    size.intervals
        .iter()
        .rev()
        .map(|&(n, d)| (fract_to_interval(n, d), (n, d)))
        .min_by_key(|&(iv, _)| iv.abs_diff(want))
        .unwrap_or((want, interval_to_fract(want)))
}

/// The interval `format` streams at when `requested` (100 ns units, 0 for
/// none) was asked for: the nearest one its frame size supports, or the
/// request itself when the table has no such size.
pub fn effective_frame_interval(
    formats: &[FmtEntry],
    format: &PixFormat,
    requested: u32,
) -> (u32, (u32, u32)) {
    formats
        .iter()
        .find(|f| f.fourcc == format.fourcc)
        .and_then(|f| {
            f.sizes
                .iter()
                .find(|s| s.width == format.width && s.height == format.height)
        })
        .map(|size| nearest_frame_interval(size, requested))
        .unwrap_or_else(|| {
            let want = if requested == 0 {
                DEFAULT_FRAME_INTERVAL
            } else {
                requested
            };
            (want, interval_to_fract(want))
        })
}

/// Build a V4L2 `ENUM_FMT` table from parsed UVC streaming descriptors
/// (`uvc::parse_streaming_descriptors`). Formats with no mapped fourcc,
/// or with no frame sizes, are skipped — including stream-based
/// formats, which have no V4L2 fourcc (Linux parity, #2524) and no
/// frame modes to advertise.
/// Returns an empty vec if nothing maps — callers should fall back to
/// [`default_formats`].
pub fn uvc_to_v4l2_formats(formats: &[crate::uvc::StreamFormat]) -> Vec<FmtEntry> {
    let mut out = Vec::new();
    for f in formats {
        let Some((fourcc_val, desc, compressed)) = pixelfmt_fourcc(f.pixel_fmt) else {
            continue;
        };
        let mut sizes = Vec::new();
        for fm in &f.frames {
            let mut intervals: Vec<(u32, u32)> = fm
                .frame_intervals
                .iter()
                .map(|&i| interval_to_fract(i))
                .collect();
            let continuous = match (fm.continuous_min, fm.continuous_max) {
                (Some(min), Some(max)) if fm.frame_intervals.is_empty() && min <= max => {
                    Some((min, max, fm.continuous_step.unwrap_or(0)))
                }
                _ => None,
            };
            if intervals.is_empty() {
                // Continuous interval range: the list keeps the default rate,
                // ENUM_FRAMEINTERVALS reports the range itself.
                intervals.push(interval_to_fract(fm.default_frame_interval));
            }
            sizes.push(FrameSize {
                width: fm.width as u32,
                height: fm.height as u32,
                max_frame_bytes: fm.max_frame_bytes,
                intervals,
                continuous,
            });
        }
        if sizes.is_empty() {
            continue;
        }
        out.push(FmtEntry {
            fourcc: fourcc_val,
            description: String::from(desc),
            compressed,
            sizes,
        });
    }
    out
}

/// Initial capture format for a device: the first format's first frame size, or
/// the library default when the table is empty.
pub fn pix_format_from(formats: &[FmtEntry]) -> PixFormat {
    match formats
        .first()
        .and_then(|f| f.sizes.first().map(|s| (f.fourcc, s)))
    {
        Some((fourcc_val, s)) => PixFormat {
            width: s.width,
            height: s.height,
            fourcc: fourcc_val,
        },
        None => default_pix_format(),
    }
}

// ── mmap integration ───────────────────────────────────────────────────────

/// Resolve an `mmap()` offset cookie to the matching buffer: one phys address
/// per page, and the memory that the mapping has to keep.
///
/// Mirrors `vb2_mmap`: the offset selects the buffer and the frames are aliased
/// *borrowed* into the caller (never freed on munmap).
pub(crate) fn map_buffer(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    offset: u64,
    len: usize,
) -> Result<(Vec<u64>, Arc<PoolFrames>), FsError> {
    let g = dev.lock();
    let own = g
        .buffers
        .iter()
        .filter(|b| b.mmap_offset as u64 == offset)
        // Only an MMAP buffer has memory of its own to map.
        .find_map(|b| b.own.clone())
        .ok_or(FsError::InvalidData)?;
    drop(g);
    if len > own.0.len() * PAGE {
        return Err(FsError::InvalidData);
    }
    let pages = len.div_ceil(PAGE);
    let frames = own.0.iter().take(pages);
    let frames = frames.map(|f| f.start_address().raw()).collect();
    Ok((frames, own))
}

// ── the queue's owner ──────────────────────────────────────────────────────

/// `vb2_queue_is_busy`: whether the queue is another open's than the one
/// `events` belongs to.
pub(crate) fn is_busy(g: &VideoDevice, events: &Arc<IrqSafeSpinLock<FdEvents>>) -> bool {
    let owner = g.owner.as_ref().and_then(Weak::upgrade);
    owner.is_some_and(|owner| !Arc::ptr_eq(&owner, events))
}

/// `vb2_fop_release` of the open that `events` belongs to: if the queue is its
/// own, stop the stream and free the buffers. It never waits: the last use of
/// an open can go with a mapping, under the locks of `munmap`, or with a whole
/// address space, where no task runs. A task does what takes time, and the
/// queue has its owner until that is over ([`wait_for_release`]).
pub(crate) fn release(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) {
    let (buffers, stop) = {
        let mut g = dev.lock();
        let owner = g.owner.as_ref().and_then(Weak::upgrade);
        if !owner.is_some_and(|owner| Arc::ptr_eq(&owner, events)) {
            return;
        }
        let ops = g.stream_ops.filter(|_| g.streaming);
        let stop = ops.map(|ops| (ops.stop, g.index));
        g.streaming = false;
        g.clear_queue_error();
        let buffers = core::mem::take(&mut g.buffers);
        // An exporter may have more to do when its dma-buf goes.
        g.releasing = stop.is_some() || buffers.iter().any(|buf| buf.import.is_some());
        if !g.releasing {
            g.give_up_queue();
            drop(g);
            return;
        }
        (buffers, stop)
    };
    let (dev, events) = (dev.clone(), events.clone());
    narf_scheduler::spawn(async move {
        drop(buffers);
        if let Some((stop, node)) = stop {
            let _ = stop(node).await;
        }
        let mut g = dev.lock();
        g.give_up_queue();
        g.releasing = false;
        drop(g);
        drop(events);
    });
}

/// How long a request waits for the last user's stream to stop: some control
/// transfers. After that the queue is reported busy.
const RELEASE_WAIT_NS: u64 = 3_000_000_000;

/// Wait (bounded) while the queue's last user is still being cleaned up after,
/// which Linux does before `close` returns.
pub(crate) async fn wait_for_release(dev: &Arc<IrqSafeSpinLock<VideoDevice>>) {
    let deadline = narf_time::Deadline::after_ns(RELEASE_WAIT_NS);
    while dev.lock().releasing && !deadline.expired() {
        narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await;
    }
}

/// The requests that use the buffer queue, or the format that it is made for.
fn is_queue_request(nr: u32) -> bool {
    matches!(
        nr,
        VIDIOC_S_FMT
            | VIDIOC_REQBUFS
            | VIDIOC_QBUF
            | VIDIOC_EXPBUF
            | VIDIOC_DQBUF
            | VIDIOC_STREAMON
            | VIDIOC_STREAMOFF
    )
}

/// The requests that set the queue up, start or stop it, or change the format
/// that it is made for. They go one at a time ([`VideoDevice::queue_lock`]).
fn changes_queue(nr: u32) -> bool {
    matches!(
        nr,
        VIDIOC_S_FMT | VIDIOC_REQBUFS | VIDIOC_STREAMON | VIDIOC_STREAMOFF
    )
}

// ── dma-buf export (VIDIOC_EXPBUF) ───────────────────────────────────────────

/// A dma-buf fd exported from an MMAP capture buffer. It aliases the same
/// physical frames (mapped *borrowed*, never freed on munmap) and keeps them
/// for its whole lifetime, so a GPU/other importer can map the capture buffer
/// directly. Model: the DRM dumb-buffer dma-buf in
/// `drivers/gpu/src/drm_devfs_bridge.rs`.
#[derive(Debug)]
struct VideoDmaBuf {
    memory: Arc<PoolFrames>,
    byte_len: usize,
    inode: narf_filesystem::inode_id::InodeId,
}

impl FileOps for VideoDmaBuf {
    fn ino(&self) -> u64 {
        self.inode.ino
    }

    fn inode_attrs(&self) -> narf_filesystem::InodeAttrs {
        self.inode.attrs()
    }

    /// A dma-buf is not byte-readable; it is mmap'd. `read` → EOF.
    fn read<'a>(&'a self, _offset: u64, _buf: &'a mut [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Ok(0) })
    }

    fn write<'a>(&'a self, _offset: u64, _buf: &'a [u8]) -> FsFuture<'a, usize> {
        Box::pin(async move { Err(FsError::Unsupported) })
    }

    fn stat(&self) -> Stat {
        Stat {
            size: self.byte_len as u64,
            blocks: (self.byte_len as u64).div_ceil(512),
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    /// Alias the capture buffer's frames into the importer's address space.
    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        let off = offset as usize;
        let frames = &self.memory.0;
        if off % PAGE != 0 || off + len > frames.len() * PAGE {
            return Err(FsError::InvalidData);
        }
        let start = off / PAGE;
        let pages = len.div_ceil(PAGE);
        Ok(frames
            .iter()
            .skip(start)
            .take(pages)
            .map(|f| f.start_address().raw())
            .collect())
    }

    /// A mapping keeps the frames, past this fd and past the pool.
    fn mmap_lifetime(&self, _offset: u64, _len: usize) -> Option<Arc<dyn MmapLifetime>> {
        Some(self.memory.clone() as Arc<dyn MmapLifetime>)
    }
}

/// `VIDIOC_EXPBUF`: export MMAP buffer `index` as a dma-buf fd, which keeps
/// the buffer's memory when the pool goes.
fn expbuf(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    if rd_u32(b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
        return Ok(errno(EINVAL));
    }
    let index = rd_u32(b, 4) as usize;
    let flags = rd_u32(b, 12);
    let (memory, byte_len) = {
        let g = dev.lock();
        let Some(buf) = g.buffers.get(index) else {
            return Ok(errno(EINVAL));
        };
        // `vb2_core_expbuf`: an imported buffer is its exporter's to export.
        let Some(own) = &buf.own else {
            return Ok(errno(EINVAL));
        };
        (own.clone(), buf.length as usize)
    };
    // Shared header: installed into the caller's fd table.
    let dmabuf = narf_filesystem::ioctl_domain::shared_file(VideoDmaBuf {
        memory,
        byte_len,
        inode: narf_filesystem::dma_buf::dma_buf_inode(),
    });
    let fd = ctx.install_file(dmabuf, flags & O_CLOEXEC != 0)?;
    wr_i32(b, 16, fd); // v4l2_exportbuffer.fd
    Ok(0)
}

// ── ioctl dispatch (video_usercopy model) ──────────────────────────────────

/// Handle one `VIDIOC_*` ioctl against `dev`.
///
/// Mirrors `video_usercopy`: copy the `_IOC_SIZE(cmd)` user struct into a
/// kernel staging buffer (when the command carries a write direction), run the
/// handler against it, then copy it back out (when the command carries a read
/// direction and the handler succeeded).
///
/// Returns `Ok(0)` on success, `Ok(-errno as u64)` for a V4L2-level failure,
/// or propagates [`FsError::BadAddress`] (→ `EFAULT`) on a user-pointer fault.
pub fn dispatch<'a>(
    dev: Arc<IrqSafeSpinLock<VideoDevice>>,
    cmd: u32,
    arg: u64,
    ctx: &'a dyn IoctlContext,
    events: Arc<IrqSafeSpinLock<FdEvents>>,
) -> FsFuture<'a, u64> {
    Box::pin(async move {
        if ioc_type(cmd) != V4L2_IOC_MAGIC {
            return Ok(errno(ENOTTY));
        }
        // An unplugged camera answers nothing (v4l2-dev.c: `v4l2_ioctl`
        // returns -ENODEV once the video device is unregistered).
        if dev.lock().disconnected {
            return Ok(errno(ENODEV));
        }
        let nr = ioc_nr(cmd);
        let need = struct_size(nr);
        if need == 0 {
            // Known magic but unimplemented request → ENOTTY, as the v4l2 core
            // returns for an op the driver does not provide.
            return Ok(errno(ENOTTY));
        }

        // Stage buffer large enough for our fixed field offsets, but copy only
        // the user-declared `_IOC_SIZE` so an older/smaller ABI is not overrun.
        let csize = ioc_size(cmd).min(MAX_IOCTL_BUF);
        let dir = ioc_dir(cmd);
        let mut buf = vec![0u8; need.max(csize)];
        if dir & IOC_WRITE != 0 && csize > 0 {
            ctx.read(arg, &mut buf[..csize])?;
        }

        if is_control_request(nr) {
            wait_for_controls(&dev).await;
        }
        let queue_lock = dev.lock().queue_lock.clone();
        let turn = if changes_queue(nr) {
            Some(queue_lock.lock().await)
        } else {
            None
        };
        // `__video_do_ioctl` looks again once it has the lock.
        if turn.is_some() && dev.lock().disconnected {
            return Ok(errno(ENODEV));
        }
        if is_queue_request(nr) {
            wait_for_release(&dev).await;
        }
        let ret = handle(&dev, nr, &mut buf, arg, ctx, &events).await?;

        if ret == 0 && dir & IOC_READ != 0 && csize > 0 {
            ctx.write(arg, &buf[..csize])?;
        }
        Ok(ret)
    })
}

/// The requests that read or change the control list.
fn is_control_request(nr: u32) -> bool {
    matches!(
        nr,
        VIDIOC_G_CTRL
            | VIDIOC_S_CTRL
            | VIDIOC_QUERYCTRL
            | VIDIOC_QUERY_EXT_CTRL
            | VIDIOC_QUERYMENU
            | VIDIOC_G_EXT_CTRLS
            | VIDIOC_S_EXT_CTRLS
            | VIDIOC_TRY_EXT_CTRLS
    )
}

/// How long a control ioctl waits for a camera's control list that is still
/// being queried. A handful of control transfers takes milliseconds; this
/// bounds the wait if the query stalls, after which the list is reported as
/// it stands.
const CONTROLS_WAIT_NS: u64 = 3_000_000_000;

/// Wait (bounded) while the class driver is still querying the control list
/// ([`crate::devfs_bridge::set_controls_pending`]).
async fn wait_for_controls(dev: &Arc<IrqSafeSpinLock<VideoDevice>>) {
    let deadline = narf_time::Deadline::after_ns(CONTROLS_WAIT_NS);
    while !deadline.expired() {
        {
            let g = dev.lock();
            if !g.controls_pending || g.disconnected {
                return;
            }
        }
        narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await;
    }
}

/// Run one request against the staging buffer `b`, which has already been
/// copied in (if the command carries a write direction). The handler fills `b`
/// in place for copy-out.
async fn handle(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    nr: u32,
    b: &mut [u8],
    arg: u64,
    ctx: &dyn IoctlContext,
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> Result<u64, FsError> {
    // `vb2_ioctl_qbuf` and its like. QUERYBUF is for everybody, and REQBUFS
    // looks at its arguments first.
    if matches!(
        nr,
        VIDIOC_QBUF | VIDIOC_EXPBUF | VIDIOC_DQBUF | VIDIOC_STREAMON | VIDIOC_STREAMOFF
    ) && is_busy(&dev.lock(), events)
    {
        return Ok(errno(EBUSY));
    }
    Ok(match nr {
        VIDIOC_QUERYCAP => query_cap(dev, b),
        VIDIOC_ENUM_FMT => enum_fmt(dev, b),
        VIDIOC_G_FMT => g_fmt(dev, b),
        VIDIOC_S_FMT => s_fmt(dev, b, true),
        VIDIOC_TRY_FMT => s_fmt(dev, b, false),
        VIDIOC_ENUM_FRAMESIZES => enum_framesizes(dev, b),
        VIDIOC_ENUM_FRAMEINTERVALS => enum_frameintervals(dev, b),
        VIDIOC_REQBUFS => reqbufs(dev, b, events),
        VIDIOC_QUERYBUF => querybuf(dev, b, ctx)?,
        VIDIOC_QBUF => qbuf(dev, b, ctx).await?,
        VIDIOC_EXPBUF => expbuf(dev, b, ctx)?,
        VIDIOC_DQBUF => dqbuf(dev, b, ctx).await?,
        VIDIOC_STREAMON => streamon(dev, b, true, events).await,
        VIDIOC_STREAMOFF => streamon(dev, b, false, events).await,
        VIDIOC_G_PARM => g_parm(dev, b),
        VIDIOC_S_PARM => s_parm(dev, b),
        VIDIOC_G_CTRL => g_ctrl(dev, b).await,
        VIDIOC_S_CTRL => s_ctrl(dev, b, events).await,
        VIDIOC_QUERYCTRL => queryctrl(dev, b),
        VIDIOC_QUERY_EXT_CTRL => query_ext_ctrl(dev, b),
        VIDIOC_QUERYMENU => querymenu(dev, b),
        VIDIOC_G_EXT_CTRLS => ext_ctrls(dev, b, arg, ctx, ExtCtrlOp::Get, events).await?,
        VIDIOC_S_EXT_CTRLS => ext_ctrls(dev, b, arg, ctx, ExtCtrlOp::Set, events).await?,
        VIDIOC_TRY_EXT_CTRLS => ext_ctrls(dev, b, arg, ctx, ExtCtrlOp::Try, events).await?,
        VIDIOC_SUBSCRIBE_EVENT => subscribe_event(dev, b, events),
        VIDIOC_UNSUBSCRIBE_EVENT => unsubscribe_event(b, events),
        VIDIOC_DQEVENT => dqevent(b, events),
        VIDIOC_CROPCAP => cropcap(dev, b),
        VIDIOC_G_CROP => g_crop(dev, b),
        VIDIOC_S_CROP => s_crop(b),
        VIDIOC_G_SELECTION => g_selection(dev, b),
        VIDIOC_S_SELECTION => s_selection(dev, b),
        VIDIOC_ENUMINPUT => enuminput(b),
        VIDIOC_G_INPUT => g_input(b),
        VIDIOC_S_INPUT => s_input(b),
        _ => errno(ENOTTY),
    })
}

fn query_cap(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let (name, idx) = {
        let g = dev.lock();
        (g.name.clone(), g.index)
    };
    wr_cstr(b, 0, 16, "narf-uvc"); // driver[16]
    wr_cstr(b, 16, 32, &name); // card[32]
    let bus = alloc::format!("usb-narf-{}", idx);
    wr_cstr(b, 48, 32, &bus); // bus_info[32]
    wr_u32(b, 80, V4L2_VERSION); // version
    let caps = V4L2_CAP_VIDEO_CAPTURE
        | V4L2_CAP_VIDEO_CAPTURE_MPLANE
        | V4L2_CAP_STREAMING
        | V4L2_CAP_READWRITE
        | V4L2_CAP_EXT_PIX_FORMAT
        | V4L2_CAP_DEVICE_CAPS;
    wr_u32(b, 84, caps); // capabilities
    wr_u32(b, 88, caps & !V4L2_CAP_DEVICE_CAPS); // device_caps
    0
}

fn enum_fmt(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let index = rd_u32(b, 0) as usize;
    if rd_u32(b, 4) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
        return errno(EINVAL);
    }
    let g = dev.lock();
    let Some(fmt) = g.formats.get(index) else {
        return errno(EINVAL);
    };
    wr_u32(
        b,
        8,
        if fmt.compressed {
            V4L2_FMT_FLAG_COMPRESSED
        } else {
            0
        },
    ); // flags
    wr_cstr(b, 12, 32, &fmt.description); // description[32]
    wr_u32(b, 44, fmt.fourcc); // pixelformat
    wr_u32(b, 48, 0); // mbus_code
    0
}

/// Write the `v4l2_pix_format` prefix of a `v4l2_format` buffer.
///
/// `fmt.pix` begins at **offset 8**, not 4: the `v4l2_format` union is
/// 8-byte aligned because `v4l2_window` (a union member) holds pointers, so
/// the `__u32 type` is followed by 4 bytes of padding.
fn write_pix_format(b: &mut [u8], fmt: &PixFormat, sizeimage: u32) {
    wr_u32(b, 0, V4L2_BUF_TYPE_VIDEO_CAPTURE); // type
    wr_u32(b, 8, fmt.width); // pix.width
    wr_u32(b, 12, fmt.height); // pix.height
    wr_u32(b, 16, fmt.fourcc); // pix.pixelformat
    wr_u32(b, 20, V4L2_FIELD_NONE); // pix.field
    wr_u32(b, 24, fmt.bytesperline()); // pix.bytesperline
    wr_u32(b, 28, sizeimage); // pix.sizeimage
    wr_u32(b, 32, V4L2_COLORSPACE_SRGB); // pix.colorspace
}

/// Write the `v4l2_pix_format_mplane` form of a `v4l2_format` buffer as a single
/// plane (UVC is single-planar). `pix_mp` begins at offset 8 like `pix`; its
/// `plane_fmt[0]` is at offset 28 (`sizeimage`,`bytesperline`) and `num_planes`
/// at offset 188.
fn write_pix_format_mplane(b: &mut [u8], fmt: &PixFormat, sizeimage: u32) {
    wr_u32(b, 0, V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE); // type
    wr_u32(b, 8, fmt.width); // pix_mp.width
    wr_u32(b, 12, fmt.height); // pix_mp.height
    wr_u32(b, 16, fmt.fourcc); // pix_mp.pixelformat
    wr_u32(b, 20, V4L2_FIELD_NONE); // pix_mp.field
    wr_u32(b, 24, V4L2_COLORSPACE_SRGB); // pix_mp.colorspace
    wr_u32(b, 28, sizeimage); // plane_fmt[0].sizeimage
    wr_u32(b, 32, fmt.bytesperline()); // plane_fmt[0].bytesperline
    b[188] = 1; // num_planes
}

/// `true` for the single-planar capture buf type, `false` for the multiplanar
/// one; any other buf type is rejected by the caller.
fn is_mplane(btype: u32) -> bool {
    btype == V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE
}

fn g_fmt(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let btype = rd_u32(b, 0);
    if btype != V4L2_BUF_TYPE_VIDEO_CAPTURE && !is_mplane(btype) {
        return errno(EINVAL);
    }
    let (fmt, sizeimage) = {
        let g = dev.lock();
        (g.format, image_size(&g.formats, &g.format))
    };
    for byte in b.iter_mut() {
        *byte = 0;
    }
    if is_mplane(btype) {
        write_pix_format_mplane(b, &fmt, sizeimage);
    } else {
        write_pix_format(b, &fmt, sizeimage);
    }
    0
}

/// `sizeimage` of `fmt`, and the length of a buffer for it: for a compressed
/// format as much as the camera says a frame has, if that is more than
/// [`PixFormat::sizeimage`].
fn image_size(formats: &[FmtEntry], fmt: &PixFormat) -> u32 {
    let told = formats
        .iter()
        .filter(|f| f.compressed && f.fourcc == fmt.fourcc)
        .flat_map(|f| &f.sizes)
        .filter(|s| (s.width, s.height) == (fmt.width, fmt.height))
        .map(|s| s.max_frame_bytes)
        .max()
        .unwrap_or(0);
    fmt.sizeimage().max(told.min(crate::uvc::MAX_FRAME_BYTES))
}

/// Resolve a requested (fourcc,w,h) to the closest supported format.
fn resolve_format(formats: &[FmtEntry], fourcc: u32, w: u32, h: u32) -> PixFormat {
    let entry = formats
        .iter()
        .find(|f| f.fourcc == fourcc)
        .or_else(|| formats.first());
    let Some(entry) = entry else {
        return PixFormat {
            width: w.max(1),
            height: h.max(1),
            fourcc,
        };
    };
    // Pick the discrete size with the smallest area distance to the request.
    let best = entry.sizes.iter().min_by_key(|s| {
        let dw = (s.width as i64 - w as i64).abs();
        let dh = (s.height as i64 - h as i64).abs();
        dw + dh
    });
    match best {
        Some(s) => PixFormat {
            width: s.width,
            height: s.height,
            fourcc: entry.fourcc,
        },
        None => PixFormat {
            width: w.max(1),
            height: h.max(1),
            fourcc: entry.fourcc,
        },
    }
}

fn s_fmt(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8], commit: bool) -> u64 {
    let btype = rd_u32(b, 0);
    if btype != V4L2_BUF_TYPE_VIDEO_CAPTURE && !is_mplane(btype) {
        return errno(EINVAL);
    }
    // width/height/pixelformat live at offsets 8/12/16 for both `pix` and
    // `pix_mp` (their leading fields coincide).
    let req_w = rd_u32(b, 8);
    let req_h = rd_u32(b, 12);
    let req_fourcc = rd_u32(b, 16);
    let mut g = dev.lock();
    // S_FMT is not allowed while buffers are allocated (vb2: EBUSY).
    if commit && !g.buffers.is_empty() {
        return errno(EBUSY);
    }
    let adjusted = resolve_format(&g.formats, req_fourcc, req_w, req_h);
    let sizeimage = image_size(&g.formats, &adjusted);
    if commit {
        g.format = adjusted;
    }
    drop(g);
    for byte in b.iter_mut() {
        *byte = 0;
    }
    if is_mplane(btype) {
        write_pix_format_mplane(b, &adjusted, sizeimage);
    } else {
        write_pix_format(b, &adjusted, sizeimage);
    }
    0
}

fn enum_framesizes(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let index = rd_u32(b, 0) as usize;
    let pixfmt = rd_u32(b, 4);
    let g = dev.lock();
    let Some(entry) = g.formats.iter().find(|f| f.fourcc == pixfmt) else {
        return errno(EINVAL);
    };
    let Some(size) = entry.sizes.get(index) else {
        return errno(EINVAL);
    };
    wr_u32(b, 8, V4L2_FRMSIZE_TYPE_DISCRETE); // type
    wr_u32(b, 12, size.width); // discrete.width
    wr_u32(b, 16, size.height); // discrete.height
    0
}

fn enum_frameintervals(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let index = rd_u32(b, 0) as usize;
    let pixfmt = rd_u32(b, 4);
    let w = rd_u32(b, 8);
    let h = rd_u32(b, 12);
    let g = dev.lock();
    let Some(entry) = g.formats.iter().find(|f| f.fourcc == pixfmt) else {
        return errno(EINVAL);
    };
    let Some(size) = entry.sizes.iter().find(|s| s.width == w && s.height == h) else {
        return errno(EINVAL);
    };
    if let Some((min, max, step)) = size.continuous {
        // A continuous range is one entry carrying min/max/step, reported
        // as Linux `uvc_ioctl_enum_frameintervals()` does.
        if index != 0 {
            return errno(EINVAL);
        }
        let (min_n, min_d) = interval_to_fract(min);
        let (max_n, max_d) = interval_to_fract(max);
        let (step_n, step_d) = interval_to_fract(step.max(1));
        wr_u32(b, 16, V4L2_FRMIVAL_TYPE_CONTINUOUS); // type
        wr_u32(b, 20, min_n); // stepwise.min
        wr_u32(b, 24, min_d);
        wr_u32(b, 28, max_n); // stepwise.max
        wr_u32(b, 32, max_d);
        wr_u32(b, 36, step_n); // stepwise.step
        wr_u32(b, 40, step_d);
        return 0;
    }
    let Some(&(num, den)) = size.intervals.get(index) else {
        return errno(EINVAL);
    };
    wr_u32(b, 16, V4L2_FRMIVAL_TYPE_DISCRETE); // type
    wr_u32(b, 20, num); // discrete.numerator
    wr_u32(b, 24, den); // discrete.denominator
    0
}

/// `vb2_ioctl_reqbufs`: replace the pool. Buffers that are still mapped or
/// exported keep their memory for as long as they are.
fn reqbufs(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> u64 {
    // Clamp to a sane maximum (vb2 caps at VB2_MAX_FRAME = 32).
    let count = rd_u32(b, 0).min(32);
    let btype = rd_u32(b, 4);
    let memory = rd_u32(b, 8);
    if !matches!(
        btype,
        V4L2_BUF_TYPE_VIDEO_CAPTURE | V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE
    ) || !matches!(
        memory,
        V4L2_MEMORY_MMAP | V4L2_MEMORY_USERPTR | V4L2_MEMORY_DMABUF
    ) {
        return errno(EINVAL);
    }
    let (old, sizeimage) = {
        let mut g = dev.lock();
        if g.streaming || is_busy(&g, events) {
            return errno(EBUSY);
        }
        g.clear_queue_error();
        g.owner = None;
        (
            core::mem::take(&mut g.buffers),
            image_size(&g.formats, &g.format),
        )
    };
    drop(old);

    let pages = (sizeimage as usize).div_ceil(PAGE).max(1);
    let buf_bytes = (pages * PAGE) as u32;
    let mut buffers = Vec::with_capacity(count as usize);
    for i in 0..count {
        // Only MMAP buffers are kernel-backed up front; USERPTR/DMABUF
        // buffers get their backing at QBUF time.
        let own = if memory == V4L2_MEMORY_MMAP {
            let Some(own) = PoolFrames::alloc(pages) else {
                // `vb2_core_reqbufs`: the caller gets as many as there are.
                break;
            };
            Some(own)
        } else {
            None
        };
        buffers.push(V4l2Buffer {
            frames: own.as_ref().map_or(Vec::new(), |own| own.0.clone()),
            length: buf_bytes,
            mmap_offset: i * buf_bytes,
            bytesused: 0,
            sequence: 0,
            timestamp_ns: 0,
            state: QState::Dequeued,
            memory,
            own,
            userptr: 0,
            staged: Vec::new(),
            import: None,
            failed: false,
        });
    }
    if buffers.is_empty() && count > 0 {
        return errno(ENOMEM);
    }
    let count = buffers.len() as u32;
    {
        // Nobody else set the queue or the format up meanwhile: the caller
        // has the queue lock.
        let mut g = dev.lock();
        if count > 0 {
            g.owner = Some(Arc::downgrade(events));
        }
        g.buffers = buffers;
        g.refresh_readiness();
    }

    wr_u32(b, 0, count); // count
                         // Advertise the supported memory models (vb2 sets these capability bits).
    wr_u32(
        b,
        12,
        V4L2_BUF_CAP_SUPPORTS_MMAP
            | V4L2_BUF_CAP_SUPPORTS_USERPTR
            | V4L2_BUF_CAP_SUPPORTS_DMABUF
            | V4L2_BUF_CAP_SUPPORTS_ORPHANED_BUFS,
    );
    b[16] = 0; // flags (__u8)
    0
}

/// Fill the inline `v4l2_buffer` (88 B) describing `buf` at `index` for buf-type
/// `btype`. For single-planar buffers this also writes `m.offset`/`length`; for
/// multiplanar it writes `length = num_planes (1)` and leaves `m.planes`
/// untouched — the caller restores the user's plane pointer and writes the
/// `v4l2_plane` with [`write_plane`].
fn write_buffer_desc(b: &mut [u8], index: u32, buf: &V4l2Buffer, btype: u32) {
    for byte in b.iter_mut().take(SZ_BUFFER) {
        *byte = 0;
    }
    wr_u32(b, 0, index); // index
    wr_u32(b, 4, btype); // type
    wr_u32(b, 8, buf.bytesused); // bytesused (single-planar; 0 for mplane)
    let mut flags = V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC;
    if buf.mapped() {
        flags |= V4L2_BUF_FLAG_MAPPED;
    }
    match buf.state {
        QState::Queued => flags |= V4L2_BUF_FLAG_QUEUED,
        QState::Done => flags |= V4L2_BUF_FLAG_DONE,
        QState::Dequeued => {}
    }
    if buf.failed {
        flags |= V4L2_BUF_FLAG_ERROR;
    }
    wr_u32(b, 12, flags); // flags
    wr_u32(b, 16, V4L2_FIELD_NONE); // field
    wr_u32(b, 56, buf.sequence); // sequence
    wr_u32(b, 60, buf.memory); // memory
    if is_mplane(btype) {
        wr_u32(b, 8, 0); // bytesused lives in the plane for mplane
        wr_u32(b, 72, 1); // length = num_planes
    } else {
        wr_u32(b, 64, buf.mmap_offset); // m.offset
        wr_u32(b, 72, buf.length); // length
    }
}

/// Write a single `v4l2_plane` (64 B) at the user address `ptr` (MPLANE path).
fn write_plane(
    ctx: &dyn IoctlContext,
    ptr: u64,
    bytesused: u32,
    length: u32,
    mem_offset: u32,
) -> Result<(), FsError> {
    let mut p = [0u8; SZ_PLANE];
    wr_u32(&mut p, 0, bytesused);
    wr_u32(&mut p, 4, length);
    wr_u32(&mut p, 8, mem_offset); // m.mem_offset
    ctx.write(ptr, &p)
}

fn querybuf(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    let index = rd_u32(b, 0) as usize;
    let btype = rd_u32(b, 4);
    if !matches!(
        btype,
        V4L2_BUF_TYPE_VIDEO_CAPTURE | V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE
    ) {
        return Ok(errno(EINVAL));
    }
    // Preserve the user's plane-array pointer across the struct rewrite (mplane).
    let planes_ptr = rd_u64(b, 64);
    let g = dev.lock();
    let Some(buf) = g.buffers.get(index) else {
        return Ok(errno(EINVAL));
    };
    let (used, length, offset) = (buf.bytesused, buf.length, buf.mmap_offset);
    write_buffer_desc(b, index as u32, buf, btype);
    drop(g);
    if is_mplane(btype) {
        wr_u64(b, 64, planes_ptr); // restore m.planes
        write_plane(ctx, planes_ptr, used, length, offset)?;
    }
    Ok(0)
}

async fn qbuf(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    let index = rd_u32(b, 0) as usize;
    let btype = rd_u32(b, 4);
    let memory = rd_u32(b, 60);
    if !matches!(
        btype,
        V4L2_BUF_TYPE_VIDEO_CAPTURE | V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE
    ) {
        return Ok(errno(EINVAL));
    }
    // vb2_core_qbuf: a failed queue takes no buffers until it is reset.
    if dev.lock().queue_error {
        return Ok(errno(EIO));
    }
    // The `m` union (fd / userptr) is inline for single-planar buffers and in
    // `plane[0]` for multiplanar.
    let planes_ptr = rd_u64(b, 64);
    let (fd_val, userptr_val) = if is_mplane(btype) {
        let mut p = [0u8; SZ_PLANE];
        ctx.read(planes_ptr, &mut p)?;
        (rd_i32(&p, 8), rd_u64(&p, 8))
    } else {
        (rd_i32(b, 64), rd_u64(b, 64))
    };
    // For DMABUF, resolve the imported file's frames before taking the lock.
    let mut imported = None;
    if memory == V4L2_MEMORY_DMABUF {
        // `__prepare_dmabuf`: EINVAL for a descriptor that is not a dma-buf,
        // and for a dma-buf shorter than the buffer.
        let file = ctx.file(fd_val).map_err(|_| FsError::InvalidData)?;
        let length = dev.lock().buffers.get(index).map(|buf| buf.length as usize);
        if let Some(len) = length {
            imported = import_dmabuf(file, len).await;
        }
        if imported.is_none() {
            return Ok(errno(EINVAL));
        }
    }
    let userptr = if memory == V4L2_MEMORY_USERPTR {
        userptr_val
    } else {
        0
    };
    let mut staging = Vec::new();
    if memory == V4L2_MEMORY_USERPTR {
        let length = dev.lock().buffers.get(index).map(|buf| buf.length as usize);
        if staging.try_reserve_exact(length.unwrap_or(0)).is_err() {
            return Ok(errno(ENOMEM));
        }
    }

    // The import that this one replaces, which goes after the lock.
    let mut replaced = None;
    let mut g = dev.lock();
    let Some(buf) = g.buffers.get_mut(index) else {
        return Ok(errno(EINVAL));
    };
    // The memory model must match what REQBUFS set up.
    if buf.memory != memory {
        return Ok(errno(EINVAL));
    }
    // Re-queuing an already-queued buffer is EINVAL (vb2: __vb2_qbuf).
    if buf.state == QState::Queued {
        return Ok(errno(EINVAL));
    }
    match memory {
        V4L2_MEMORY_USERPTR => {
            buf.userptr = userptr;
            // What it had goes after the lock.
            core::mem::swap(&mut buf.staged, &mut staging);
        }
        V4L2_MEMORY_DMABUF => {
            if let Some((frames, import)) = imported.take() {
                buf.frames = frames;
                replaced = buf.import.replace(import);
            }
        }
        _ => {}
    }
    buf.state = QState::Queued;
    buf.bytesused = 0;
    buf.failed = false;
    let (length, offset) = (buf.length, buf.mmap_offset);
    write_buffer_desc(b, index as u32, buf, btype);
    drop(g);
    drop(replaced);
    drop(staging);
    if is_mplane(btype) {
        wr_u64(b, 64, planes_ptr);
        write_plane(ctx, planes_ptr, 0, length, offset)?;
    }
    Ok(0)
}

/// Try to complete one queued buffer from a pending captured frame. Returns the
/// index of a `Done` buffer ready for dequeue, if any.
fn try_complete_buffer(g: &mut VideoDevice) -> Option<usize> {
    // Already-done buffer? Return the oldest by sequence.
    if let Some((i, _)) = g
        .buffers
        .iter()
        .enumerate()
        .filter(|(_, b)| b.state == QState::Done)
        .min_by_key(|(_, b)| b.sequence)
    {
        return Some(i);
    }
    // Otherwise, pull a frame from the fallback queue and fill the first queued
    // buffer, stamping the timestamp now (less precise than the live
    // `fill_queued_buffer` path, used only when a frame arrived before QBUF).
    let frame = g.pop_frame()?;
    if fill_queued_buffer(g, &frame.data, narf_time::monotonic_ns()) {
        g.buffers.iter().position(|b| b.state == QState::Done)
    } else {
        None
    }
}

/// Fill the first `Queued` buffer with `data`, stamping `ts_ns` and the next
/// sequence number, and mark it `Done`. Returns `false` if no buffer is queued.
/// This is the *live* capture path: the driver calls it the moment a frame
/// completes, so the timestamp reflects capture time, not dequeue time.
pub fn fill_queued_buffer(dev: &mut VideoDevice, data: &[u8], ts_ns: u64) -> bool {
    let seq = dev.sequence;
    let Some(idx) = dev.buffers.iter().position(|b| b.state == QState::Queued) else {
        return false;
    };
    let buf = &mut dev.buffers[idx];
    let used = buf.fill(data);
    buf.failed = used.is_none();
    buf.bytesused = used.unwrap_or(0);
    buf.sequence = seq;
    buf.timestamp_ns = ts_ns;
    buf.state = QState::Done;
    dev.sequence = dev.sequence.wrapping_add(1);
    true
}

async fn dqbuf(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    let btype = rd_u32(b, 4);
    let memory = rd_u32(b, 60);
    let planes_ptr = rd_u64(b, 64);
    if !matches!(
        btype,
        V4L2_BUF_TYPE_VIDEO_CAPTURE | V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE
    ) || !matches!(
        memory,
        V4L2_MEMORY_MMAP | V4L2_MEMORY_USERPTR | V4L2_MEMORY_DMABUF
    ) {
        return Ok(errno(EINVAL));
    }
    // Streaming must be active and buffers queued (vb2: EINVAL otherwise).
    {
        let g = dev.lock();
        // A failed stream (`vb2_queue_error`) fails DQBUF (`-EIO`).
        if g.queue_error {
            return Ok(errno(EIO));
        }
        if !g.streaming || g.buffers.iter().all(|b| b.state == QState::Dequeued) {
            return Ok(errno(EINVAL));
        }
    }

    // Loop until a buffer completes. Non-blocking opens get EAGAIN immediately;
    // blocking opens park on the wheel and retry (matches vb2_dqbuf).
    loop {
        {
            let mut g = dev.lock();
            if let Some(idx) = try_complete_buffer(&mut g) {
                // Dequeued state → write_buffer_desc emits flags without
                // QUEUED/DONE (the buffer is now owned by userspace).
                g.buffers[idx].state = QState::Dequeued;
                let ns = g.buffers[idx].timestamp_ns;
                // USERPTR: the capture pump staged the bytes in kernel memory;
                // copy them into the caller's address space now (we are in the
                // DQBUF syscall, so `ctx` targets the right process). Taken,
                // not copied: a frame is too long to allocate for here.
                let userptr_copy = if g.buffers[idx].memory == V4L2_MEMORY_USERPTR {
                    let buf = &mut g.buffers[idx];
                    let mut bytes = core::mem::take(&mut buf.staged);
                    bytes.truncate(buf.bytesused as usize);
                    Some((buf.userptr, bytes))
                } else {
                    None
                };
                let (used, length, offset) = (
                    g.buffers[idx].bytesused,
                    g.buffers[idx].length,
                    g.buffers[idx].mmap_offset,
                );
                write_buffer_desc(b, idx as u32, &g.buffers[idx], btype);
                g.buffers[idx].failed = false;
                if !is_mplane(btype) && g.buffers[idx].memory == V4L2_MEMORY_USERPTR {
                    wr_u64(b, 64, g.buffers[idx].userptr); // m.userptr echo
                }
                wr_u64(b, 24, ns / 1_000_000_000); // timestamp.tv_sec
                wr_u64(b, 32, (ns % 1_000_000_000) / 1_000); // timestamp.tv_usec
                g.refresh_readiness();
                drop(g);
                if is_mplane(btype) {
                    wr_u64(b, 64, planes_ptr); // restore m.planes
                    write_plane(ctx, planes_ptr, used, length, offset)?;
                }
                if let Some((addr, bytes)) = userptr_copy {
                    ctx.write(addr, &bytes)?;
                }
                return Ok(0);
            }
        }
        if ctx.nonblocking() {
            return Ok(errno(EAGAIN));
        }
        // Park ~2 ms then retry; a captured frame or STREAMOFF wakes progress.
        narf_time::SleepUntil::new(narf_time::Deadline::after_ms(2).as_instant()).await;
        let g = dev.lock();
        // The stream died or the camera was unplugged while we waited:
        // `__vb2_wait_for_done_vb` returns -EIO on `q->error`.
        if g.queue_error {
            return Ok(errno(EIO));
        }
        if !g.streaming {
            return Ok(errno(EINTR));
        }
    }
}

async fn streamon(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    on: bool,
    events: &IrqSafeSpinLock<FdEvents>,
) -> u64 {
    // arg points to an `int` buf-type.
    if rd_u32(b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
        return errno(EINVAL);
    }
    if on {
        // Snapshot the streaming hooks and the S_FMT-committed format
        // under the lock; the device lock is never held across the
        // hardware call (the capture pump takes it to deliver frames).
        let (ops, node, format) = {
            let g = dev.lock();
            if g.buffers.is_empty() {
                return errno(EINVAL);
            }
            if g.streaming {
                // Already streaming: STREAMON is a no-op success and
                // must not re-run the hardware negotiation.
                return 0;
            }
            (g.stream_ops, g.index, g.format)
        };
        if let Some(ops) = ops {
            // The hardware composition runs first; only a successful
            // negotiation marks the device streaming. A failure fails
            // the ioctl — a stream that never started must not look
            // like one that is merely slow (no black streams).
            if let Err(e) = (ops.start)(node, format).await {
                return errno(if e > 0 { e } else { EIO });
            }
        }
        dev.lock().streaming = true;
        return 0;
    }
    // STREAMOFF: reverse the composition first (stop the capture pump,
    // release the streaming alternate setting), then reset local state.
    // The hook's result is ignored — local teardown always completes.
    let (ops, node, was_streaming) = {
        let mut g = dev.lock();
        let was = g.streaming;
        g.streaming = false;
        (g.stream_ops, g.index, was)
    };
    if was_streaming {
        if let Some(ops) = ops {
            let _ = (ops.stop)(node).await;
        }
    }
    let mut g = dev.lock();
    // STREAMOFF returns all buffers to the dequeued state and drops any
    // pending captured frames (vb2_streamoff).
    for buf in g.buffers.iter_mut() {
        buf.state = QState::Dequeued;
        buf.bytesused = 0;
        buf.failed = false;
    }
    g.clear_frames();
    g.clear_queue_error();
    g.refresh_readiness();
    drop(g);
    // Signal end-of-stream to subscribers (vb2 queues V4L2_EVENT_EOS).
    events.lock().enqueue(V4L2_EVENT_EOS, 0, [0u8; 64]);
    0
}

/// `VIDIOC_G_PARM`: the capture frame interval STREAMON requests.
fn g_parm(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    if rd_u32(b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
        return errno(EINVAL);
    }
    let (_, fract) = {
        let g = dev.lock();
        effective_frame_interval(&g.formats, &g.format, g.frame_interval)
    };
    write_streamparm(b, fract);
    0
}

/// `VIDIOC_S_PARM`: request a capture frame interval. It is snapped to the
/// nearest one the current frame size supports and reported back, and is
/// what the next STREAMON asks the camera for (Linux
/// `uvc_v4l2_set_streamparm()`). A zero fraction asks for the default rate.
/// `EBUSY` while streaming: the interval is part of the committed stream
/// parameters, as on Linux.
fn s_parm(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    if rd_u32(b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
        return errno(EINVAL);
    }
    // capture.timeperframe sits at offset 12 (capability, capturemode).
    let requested = fract_to_interval(rd_u32(b, 12), rd_u32(b, 16));
    let fract = {
        let mut g = dev.lock();
        if g.streaming {
            return errno(EBUSY);
        }
        let (interval, fract) = effective_frame_interval(&g.formats, &g.format, requested);
        g.frame_interval = if requested == 0 { 0 } else { interval };
        fract
    };
    write_streamparm(b, fract);
    0
}

fn write_streamparm(b: &mut [u8], (num, den): (u32, u32)) {
    // parm.capture begins at offset 4 (union is 4-byte aligned).
    for byte in b.iter_mut() {
        *byte = 0;
    }
    wr_u32(b, 0, V4L2_BUF_TYPE_VIDEO_CAPTURE); // type
    wr_u32(b, 4, V4L2_CAP_TIMEPERFRAME); // capture.capability
    wr_u32(b, 8, 0); // capture.capturemode
    wr_u32(b, 12, num); // timeperframe.numerator
    wr_u32(b, 16, den); // timeperframe.denominator
    wr_u32(b, 24, 1); // readbuffers
}

/// `VIDIOC_G_CTRL`: read the control's current value.
///
/// With [`ControlOps`] installed the value comes from hardware
/// GET_CUR (routed by the class driver through
/// `uvc::control::route_control`); the cache is refreshed from the
/// device-reported value. A failed transfer fails the ioctl with
/// that errno and leaves the cache untouched. Without hooks the
/// cached value is reported, as before.
async fn g_ctrl(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let id = rd_u32(b, 0);
    let (index, ops) = {
        let g = dev.lock();
        if !g.controls.iter().any(|c| c.id == id) {
            return errno(EINVAL);
        }
        (g.index, g.control_ops)
    };
    let Some(ops) = ops else {
        let g = dev.lock();
        let c = g.controls.iter().find(|c| c.id == id).unwrap();
        wr_i32(b, 4, c.value);
        return 0;
    };
    match (ops.get)(index, id).await {
        Ok(value) => {
            let mut g = dev.lock();
            if let Some(c) = g.controls.iter_mut().find(|c| c.id == id) {
                c.value = value;
            }
            wr_i32(b, 4, value);
            0
        }
        Err(e) => errno(e),
    }
}

/// `VIDIOC_S_CTRL`: set the control's current value.
///
/// The value is clamped to the descriptor-reported `[min, max]`
/// and snapped to `step` first. With [`ControlOps`] installed the
/// clamped value goes to hardware SET_CUR; only the
/// device-confirmed value is cached and reported back, and a
/// control-change event is emitted for it. A failed transfer fails
/// the ioctl with that errno and the cache keeps the previous
/// value — never the value the hardware never took. Without hooks
/// the cache-only behaviour is preserved.
async fn s_ctrl(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    events: &IrqSafeSpinLock<FdEvents>,
) -> u64 {
    let id = rd_u32(b, 0);
    let val_in = rd_i32(b, 4);
    let (index, clamped, ops) = {
        let g = dev.lock();
        let Some(c) = g.controls.iter().find(|c| c.id == id) else {
            return errno(EINVAL);
        };
        if c.flags & V4L2_CTRL_FLAG_READ_ONLY != 0 {
            return errno(EACCES);
        }
        // Clamp/snap an integer, normalise a boolean, check a menu item.
        let val = match c.validate(val_in) {
            Ok(v) => v,
            Err(e) => return errno(e),
        };
        (g.index, val, g.control_ops)
    };
    let Some(ops) = ops else {
        let mut g = dev.lock();
        let Some(c) = g.controls.iter_mut().find(|c| c.id == id) else {
            return errno(EINVAL);
        };
        c.value = clamped;
        let snapshot = *c;
        drop(g);
        wr_i32(b, 4, clamped); // report the clamped value back
        emit_ctrl_event(events, &snapshot);
        return 0;
    };
    match (ops.set)(index, id, clamped).await {
        Ok(confirmed) => {
            let mut g = dev.lock();
            let Some(c) = g.controls.iter_mut().find(|c| c.id == id) else {
                return errno(EINVAL);
            };
            c.value = confirmed;
            let snapshot = *c;
            drop(g);
            wr_i32(b, 4, confirmed);
            emit_ctrl_event(events, &snapshot);
            0
        }
        Err(e) => errno(e),
    }
}

/// Queue a `V4L2_EVENT_CTRL` value-change event for a control. No-op unless the
/// fd has subscribed to that control id.
fn emit_ctrl_event(events: &IrqSafeSpinLock<FdEvents>, c: &ControlState) {
    // v4l2_event_ctrl laid out within the 64-byte `u` payload (offset 0 = `u`).
    let mut p = [0u8; 64];
    wr_u32(&mut p, 0, V4L2_EVENT_CTRL_CH_VALUE); // changes
    wr_u32(&mut p, 4, c.ctrl_type); // type
    wr_i32(&mut p, 8, c.value); // value (union @8)
    wr_u32(&mut p, 16, c.flags); // flags
    wr_i32(&mut p, 20, c.min); // minimum
    wr_i32(&mut p, 24, c.max); // maximum
    wr_i32(&mut p, 28, c.step); // step
    wr_i32(&mut p, 32, c.default); // default_value
    events.lock().enqueue(V4L2_EVENT_CTRL, c.id, p);
}

fn queryctrl(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let Some(c) = find_ctrl(dev, rd_u32(b, 0)) else {
        return errno(EINVAL);
    };
    wr_u32(b, 0, c.id); // id (resolved, for NEXT_CTRL)
    wr_u32(b, 4, c.ctrl_type); // type
    wr_cstr(b, 8, 32, c.name); // name[32]
    wr_i32(b, 40, c.min); // minimum
    wr_i32(b, 44, c.max); // maximum
    wr_i32(b, 48, c.step); // step
    wr_i32(b, 52, c.default); // default_value
    wr_u32(b, 56, c.flags); // flags
    0
}

/// Resolve a `QUERYCTRL`/`QUERY_EXT_CTRL` id: the control itself, or with
/// `V4L2_CTRL_FLAG_NEXT_CTRL` the one with the smallest id above it. Every
/// control here is a simple (non-compound) one, so `NEXT_COMPOUND` alone
/// finds nothing and together with `NEXT_CTRL` walks the same list
/// (v4l2-ctrls-api.c `v4l2_query_ext_ctrl()`).
fn find_ctrl(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, raw_id: u32) -> Option<ControlState> {
    let next = raw_id & V4L2_CTRL_FLAG_NEXT_CTRL != 0;
    let compound = raw_id & V4L2_CTRL_FLAG_NEXT_COMPOUND != 0;
    let id = raw_id & !(V4L2_CTRL_FLAG_NEXT_CTRL | V4L2_CTRL_FLAG_NEXT_COMPOUND);
    let g = dev.lock();
    if compound && !next {
        return None;
    }
    if next {
        // Smallest control id strictly greater than `id` (NEXT_CTRL walk).
        g.controls
            .iter()
            .filter(|c| c.id > id)
            .min_by_key(|c| c.id)
            .copied()
    } else {
        g.controls.iter().find(|c| c.id == id).copied()
    }
}

/// `VIDIOC_QUERY_EXT_CTRL`: the 64-bit form of `QUERYCTRL` that v4l2-ctl and
/// libv4l2 try first. Every control is a single 32-bit element.
fn query_ext_ctrl(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let Some(c) = find_ctrl(dev, rd_u32(b, 0)) else {
        return errno(EINVAL);
    };
    for byte in b.iter_mut() {
        *byte = 0;
    }
    wr_u32(b, 0, c.id); // id
    wr_u32(b, 4, c.ctrl_type); // type
    wr_cstr(b, 8, 32, c.name); // name[32]
    wr_i64(b, 40, i64::from(c.min)); // minimum
    wr_i64(b, 48, i64::from(c.max)); // maximum
    wr_u64(b, 56, c.step.max(0) as u64); // step
    wr_i64(b, 64, i64::from(c.default)); // default_value
    wr_u32(b, 72, c.flags); // flags
    wr_u32(b, 76, 4); // elem_size
    wr_u32(b, 80, 1); // elems
    wr_u32(b, 84, 0); // nr_of_dims
    0
}

/// `VIDIOC_QUERYMENU`: the name of item `index` of menu control `id`.
/// `EINVAL` for a non-menu control or an item the camera does not offer,
/// which is how applications skip the gaps in a menu (v4l2-ctrls-api.c
/// `v4l2_querymenu()`).
fn querymenu(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let id = rd_u32(b, 0);
    let index = rd_u32(b, 4);
    let name = {
        let g = dev.lock();
        g.controls
            .iter()
            .find(|c| c.id == id)
            .and_then(|c| c.menu_item(index))
    };
    let Some(name) = name else {
        return errno(EINVAL);
    };
    for byte in b[8..].iter_mut() {
        *byte = 0;
    }
    wr_cstr(b, 8, 32, name); // name[32]
    0
}

/// Which `VIDIOC_*_EXT_CTRLS` operation is being performed.
#[derive(Copy, Clone, PartialEq, Eq)]
enum ExtCtrlOp {
    Get,
    Set,
    Try,
}

/// Make `value` the value of control `id`, and return the control, `None` if
/// it is not there any more. By value: the caller goes on to write to user
/// memory, which can fault and wait, and must not have the device locked then.
fn store_control(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    id: u32,
    value: i32,
) -> Option<ControlState> {
    let mut g = dev.lock();
    let c = g.controls.iter_mut().find(|c| c.id == id)?;
    c.value = value;
    Some(*c)
}

/// Handle `VIDIOC_G/S/TRY_EXT_CTRLS`. The top `v4l2_ext_controls` struct is
/// already staged in `b`; the per-control array lives at the user pointer
/// `b[24]`, read/written one `v4l2_ext_control` at a time through `ctx`.
///
/// Only integer controls in the USER class are exposed, so each control's value
/// is the 32-bit `value` field at offset 12 of `v4l2_ext_control`. On an
/// unknown id (or an attempt to set the read-only default-value set) the
/// 1-based failing index is written to `error_idx` and `EINVAL` is returned, as
/// `v4l2-ioctl.c::v4l2_g/s_ext_ctrls` do.
async fn ext_ctrls(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    arg: u64,
    ctx: &dyn IoctlContext,
    op: ExtCtrlOp,
    events: &IrqSafeSpinLock<FdEvents>,
) -> Result<u64, FsError> {
    let which = rd_u32(b, 0);
    let count = rd_u32(b, 4);
    let ptr = rd_u64(b, 24);
    // error_idx == count signals "no error" on the success copy-out.
    wr_u32(b, 8, count);
    if which != V4L2_CTRL_WHICH_CUR_VAL && which != V4L2_CTRL_WHICH_DEF_VAL {
        return Ok(errno(EINVAL));
    }
    if count == 0 {
        return Ok(0);
    }
    let defaults = which == V4L2_CTRL_WHICH_DEF_VAL;

    // Write `error_idx` straight to the user struct and fail.
    let fail_at = |i: u32| -> Result<u64, FsError> {
        ctx.write(arg.wrapping_add(8), &i.to_ne_bytes())?;
        Ok(errno(EINVAL))
    };
    // Same, but with the hardware hook's errno (e.g. EIO) instead of EINVAL.
    let fail_at_errno = |i: u32, e: i64| -> Result<u64, FsError> {
        ctx.write(arg.wrapping_add(8), &i.to_ne_bytes())?;
        Ok(errno(e))
    };

    for i in 0..count {
        let entry = ptr
            .checked_add(u64::from(i) * SZ_EXT_CONTROL as u64)
            .ok_or(FsError::BadAddress)?;
        let mut e = [0u8; SZ_EXT_CONTROL];
        ctx.read(entry, &mut e)?;
        let id = rd_u32(&e, 0);

        // Resolve the control and (for Set/Try) the clamped value
        // under the lock, then drop it: the hardware hook awaits and
        // must never run under the device lock.
        let (index, value, ops) = {
            let g = dev.lock();
            let Some(idx) = g.controls.iter().position(|c| c.id == id) else {
                drop(g);
                return fail_at(i);
            };
            let c = g.controls[idx];
            if op != ExtCtrlOp::Get && defaults {
                // The default-value set is read-only.
                drop(g);
                return fail_at(i);
            }
            let value = match op {
                ExtCtrlOp::Get => {
                    if defaults {
                        c.default
                    } else {
                        c.value
                    }
                }
                ExtCtrlOp::Set | ExtCtrlOp::Try => {
                    if c.flags & V4L2_CTRL_FLAG_READ_ONLY != 0 {
                        drop(g);
                        return fail_at_errno(i, EACCES);
                    }
                    match c.validate(rd_i32(&e, 12)) {
                        Ok(v) => v,
                        Err(err) => {
                            drop(g);
                            return fail_at_errno(i, err);
                        }
                    }
                }
            };
            (g.index, value, g.control_ops)
        };
        match op {
            ExtCtrlOp::Get => {
                // The default-value set never touches hardware.
                let v = if defaults {
                    value
                } else if let Some(ops) = ops {
                    match (ops.get)(index, id).await {
                        Ok(v) => {
                            let mut g = dev.lock();
                            if let Some(c) = g.controls.iter_mut().find(|c| c.id == id) {
                                c.value = v;
                            }
                            v
                        }
                        Err(e) => return fail_at_errno(i, e),
                    }
                } else {
                    value
                };
                wr_i32(&mut e, 12, v);
            }
            ExtCtrlOp::Set | ExtCtrlOp::Try => {
                let snapshot = if op == ExtCtrlOp::Set {
                    if let Some(ops) = ops {
                        match (ops.set)(index, id, value).await {
                            Ok(confirmed) => {
                                let Some(c) = store_control(dev, id, confirmed) else {
                                    return fail_at(i);
                                };
                                wr_i32(&mut e, 12, confirmed);
                                Some(c)
                            }
                            Err(e) => return fail_at_errno(i, e),
                        }
                    } else {
                        let Some(c) = store_control(dev, id, value) else {
                            return fail_at(i);
                        };
                        wr_i32(&mut e, 12, value);
                        Some(c)
                    }
                } else {
                    // TRY_CTRLS: clamp only, no hardware, no cache change.
                    wr_i32(&mut e, 12, value);
                    None
                };
                if let Some(s) = snapshot {
                    emit_ctrl_event(events, &s);
                }
                ctx.write(entry, &e)?;
                continue;
            }
        }
        ctx.write(entry, &e)?;
    }
    Ok(0)
}

/// `VIDIOC_SUBSCRIBE_EVENT`: record interest in `(type, id)`. If the caller
/// set `V4L2_EVENT_SUB_FL_SEND_INITIAL` for a control, queue its current value
/// immediately (Linux delivers the initial control state on subscribe).
///
/// As in `v4l2_ctrl_subscribe_event`, a control has to be one that the camera
/// has, so an open file has no more subscriptions than there are controls and
/// the end of the stream, which has no id.
fn subscribe_event(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    events: &IrqSafeSpinLock<FdEvents>,
) -> u64 {
    let ev_type = rd_u32(b, 0);
    let id = rd_u32(b, 4);
    let flags = rd_u32(b, 8);
    let (id, control) = match ev_type {
        V4L2_EVENT_CTRL => {
            let control = dev.lock().controls.iter().find(|c| c.id == id).copied();
            if control.is_none() {
                return errno(EINVAL);
            }
            (id, control)
        }
        V4L2_EVENT_EOS => (0, None),
        _ => return errno(EINVAL),
    };
    {
        let mut ev = events.lock();
        if ev.subs.contains(&(ev_type, id)) {
            // Already listening, and told of the value then.
            return 0;
        }
        ev.subs.push((ev_type, id));
    }
    if let Some(c) = control.filter(|_| flags & V4L2_EVENT_SUB_FL_SEND_INITIAL != 0) {
        emit_ctrl_event(events, &c);
    }
    0
}

/// `VIDIOC_UNSUBSCRIBE_EVENT`: drop one subscription, or all when
/// `type == V4L2_EVENT_ALL`.
fn unsubscribe_event(b: &mut [u8], events: &IrqSafeSpinLock<FdEvents>) -> u64 {
    let ev_type = rd_u32(b, 0);
    let id = match ev_type {
        V4L2_EVENT_CTRL => rd_u32(b, 4),
        _ => 0,
    };
    let mut ev = events.lock();
    if ev_type == V4L2_EVENT_ALL {
        ev.subs.clear();
        ev.queue.clear();
    } else {
        ev.subs.retain(|&(t, i)| !(t == ev_type && i == id));
        ev.queue
            .retain(|event| event.ev_type != ev_type || event.id != id);
    }
    0
}

/// `VIDIOC_DQEVENT`: pop the oldest queued event into `b`, reporting how many
/// remain in `pending`. `ENOENT` when the queue is empty (vb2 semantics).
fn dqevent(b: &mut [u8], events: &IrqSafeSpinLock<FdEvents>) -> u64 {
    let (rec, pending) = {
        let mut ev = events.lock();
        let Some(rec) = ev.queue.pop_front() else {
            return errno(ENOENT);
        };
        (rec, ev.queue.len() as u32)
    };
    for byte in b.iter_mut().take(SZ_EVENT) {
        *byte = 0;
    }
    wr_u32(b, 0, rec.ev_type); // type
    b[8..8 + 64].copy_from_slice(&rec.payload); // u (64-byte payload) @8
    wr_u32(b, 72, pending); // pending
    wr_u32(b, 76, rec.seq); // sequence
    let ns = narf_time::monotonic_ns();
    wr_u64(b, 80, ns / 1_000_000_000); // timestamp.tv_sec
    wr_u64(b, 88, ns % 1_000_000_000); // timestamp.tv_nsec
    wr_u32(b, 96, rec.id); // id
    0
}

/// Write a `v4l2_rect` (left, top, width, height) at offset `o`.
fn wr_rect(b: &mut [u8], o: usize, left: i32, top: i32, w: u32, h: u32) {
    wr_i32(b, o, left);
    wr_i32(b, o + 4, top);
    wr_u32(b, o + 8, w);
    wr_u32(b, o + 12, h);
}

/// Current capture frame dimensions.
fn frame_dims(dev: &Arc<IrqSafeSpinLock<VideoDevice>>) -> (u32, u32) {
    let g = dev.lock();
    (g.format.width, g.format.height)
}

/// `VIDIOC_CROPCAP`: the camera does not crop, so `bounds == defrect ==` the
/// full frame and the pixel aspect ratio is 1:1.
fn cropcap(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    if rd_u32(b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
        return errno(EINVAL);
    }
    let (w, h) = frame_dims(dev);
    wr_rect(b, 4, 0, 0, w, h); // bounds
    wr_rect(b, 20, 0, 0, w, h); // defrect
    wr_u32(b, 36, 1); // pixelaspect.numerator
    wr_u32(b, 40, 1); // pixelaspect.denominator
    0
}

/// `VIDIOC_G_CROP`: the crop rectangle is always the full frame.
fn g_crop(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    if rd_u32(b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
        return errno(EINVAL);
    }
    let (w, h) = frame_dims(dev);
    wr_rect(b, 4, 0, 0, w, h);
    0
}

/// `VIDIOC_S_CROP`: accepted but a no-op (no hardware cropping).
fn s_crop(b: &[u8]) -> u64 {
    if rd_u32(b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
        return errno(EINVAL);
    }
    0
}

/// `VIDIOC_G_SELECTION`: every target resolves to the full frame.
fn g_selection(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    if rd_u32(b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
        return errno(EINVAL);
    }
    let (w, h) = frame_dims(dev);
    wr_rect(b, 12, 0, 0, w, h); // r
    0
}

/// `VIDIOC_S_SELECTION`: clamp to the full frame (no cropping) and echo it back.
fn s_selection(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    if rd_u32(b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE {
        return errno(EINVAL);
    }
    let (w, h) = frame_dims(dev);
    wr_rect(b, 12, 0, 0, w, h);
    0
}

fn enuminput(b: &mut [u8]) -> u64 {
    // Single camera input only.
    if rd_u32(b, 0) != 0 {
        return errno(EINVAL);
    }
    wr_cstr(b, 4, 32, "Camera"); // name[32]
    wr_u32(b, 36, V4L2_INPUT_TYPE_CAMERA); // type
    wr_u32(b, 40, 0); // audioset
    wr_u32(b, 44, 0); // tuner
    wr_u64(b, 48, 0); // std (v4l2_std_id)
    wr_u32(b, 56, 0); // status
    wr_u32(b, 60, 0); // capabilities
    0
}

fn g_input(b: &mut [u8]) -> u64 {
    // Current input index is always 0.
    wr_u32(b, 0, 0);
    0
}

fn s_input(b: &mut [u8]) -> u64 {
    if rd_u32(b, 0) != 0 {
        return errno(EINVAL);
    }
    0
}
