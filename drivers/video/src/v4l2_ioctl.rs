// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! V4L2 `VIDIOC_*` ioctl surface and MMAP streaming buffers for
//! `/dev/video<N>`.
//!
//! They let real userspace (libv4l / ffmpeg / gstreamer / Chrome) negotiate a
//! format, allocate `V4L2_MEMORY_MMAP` buffers, map them, and queue/dequeue
//! frames. The node answers as Linux's `uvcvideo` does: one single-planar
//! capture queue, no `read()`.
//!
//! ## What is implemented
//!
//! - `VIDIOC_QUERYCAP` — capabilities (`VIDEO_CAPTURE | STREAMING | ...`).
//! - `VIDIOC_ENUM_FMT` / `ENUM_FRAMESIZES` / `ENUM_FRAMEINTERVALS`.
//! - `VIDIOC_G_FMT` / `S_FMT` / `TRY_FMT` (single-planar capture).
//! - `VIDIOC_REQBUFS` / `CREATE_BUFS` / `QUERYBUF` / `PREPARE_BUF` / `QBUF` /
//!   `DQBUF` / `EXPBUF`, with MMAP, USERPTR and DMABUF memory, and `mmap()`.
//! - `VIDIOC_STREAMON` / `STREAMOFF`. When the device carries
//!   [`StreamOps`] (installed by its class driver), STREAMON first
//!   awaits the driver's hardware start — for UVC, the COMMIT, endpoint
//!   configuration, `SET_INTERFACE`, and capture-pump start — and fails
//!   the ioctl if that fails; STREAMOFF awaits the reverse teardown
//!   before resetting local buffer state.
//! - `VIDIOC_G_PARM` / `S_PARM` (capture frame interval): the nearest one
//!   to what was asked for that a frame of the current size supports.
//!
//! `TRY_FMT`, `S_FMT` and `S_PARM` ask the camera ([`StreamOps::probe`]) and
//! answer what it says it would stream; `STREAMON` commits it to the answer
//! of the last `S_FMT` or `S_PARM` ([`VideoDevice::control`]).
//! - `VIDIOC_G_CTRL` / `S_CTRL` / `QUERYCTRL` / `QUERY_EXT_CTRL` /
//!   `QUERYMENU`. Controls carry their V4L2 type: integer, boolean or menu
//!   (power-line frequency, auto exposure), as Linux `uvc_ctrl.c` maps
//!   them; a menu control accepts only the items its mask lists. The control list is
//!   built from the device's real PU/CT descriptors at bind (see
//!   [`crate::uvc::control::supported_controls`]), and the camera tells the
//!   range of each when a request first needs it
//!   (GET_MIN/GET_MAX/GET_RES/GET_DEF). Each has the
//!   unit and the selector that it is at ([`Place`]), where G_CTRL and S_CTRL
//!   read and set it ([`ExtensionUnits::query`]), and a failed transfer fails
//!   the ioctl. The controls of a node without a camera keep what they are
//!   set to.
//! - `VIDIOC_G/S/TRY_EXT_CTRLS`, and `V4L2_EVENT_CTRL` with
//!   `VIDIOC_SUBSCRIBE_EVENT` / `UNSUBSCRIBE_EVENT` / `DQEVENT`.
//! - `VIDIOC_ENUMINPUT` / `G_INPUT` / `S_INPUT`.
//! - `VIDIOC_G_PRIORITY` / `S_PRIORITY`.
//!
//! ## Linux reference (v7.4)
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
use alloc::string::String;
use alloc::sync::{Arc, Weak};
use alloc::vec;
use alloc::vec::Vec;
use narf_lib::tcb_arena::TcbArc;

use core::future::Future;
use core::pin::Pin;
use core::sync::atomic::{AtomicU64, Ordering};
use core::task::Poll;

use narf_filesystem::{
    dma_buf::DmaBufVmap, killable::interruptible, FileOps, FileType, FsError, FsFuture,
    IoctlContext, MmapLifetime, Mode, Stat, POLL_ERR, POLL_IN, POLL_PRI,
};
use narf_lib::readiness::Readiness;
use narf_lib::sync::IrqSafeSpinLock;
use narf_memory::address_space::UserPagePin;
use narf_memory::frame::{alloc_frame_above_min, free_frame, PhysFrame};
use narf_memory::PhysAddr;

use crate::devfs_bridge::{controls_of, CameraUse, VideoDevice};
use crate::uvc::commit::VsProbeCommit;
use crate::uvc::{ControlId, RawFormat};

#[path = "compat_ioctl32.rs"]
mod compat32;
#[path = "control_map.rs"]
mod control_map;
#[path = "extension_unit.rs"]
mod extension_unit;
#[path = "meta_node.rs"]
mod meta;
#[path = "v4l2_names.rs"]
mod names;
#[path = "unit_controls.rs"]
mod unit_controls;

pub use control_map::{map_standard, Mapping};
pub(crate) use extension_unit::UnitInfo;
pub use extension_unit::{is_refused, parameter, ExtensionUnit, ExtensionUnits, UnitHookFuture};
pub(crate) use meta::complete as complete_metadata;
pub use meta::{deliver_header, MetaStream, V4L2_META_FMT_D4XX, V4L2_META_FMT_UVC_MSXU_1_5};
pub(crate) use unit_controls::Known;
pub use unit_controls::{standard_guid, Place, ASK_DEF, ASK_MAX, ASK_MIN, ASK_RES};
use unit_controls::{Changes, Dirty};

// ── Linux errno values (asm-generic/errno-base.h, errno.h) ─────────────────

const ENOENT: i64 = 2;
const EIO: i64 = 5;
const EAGAIN: i64 = 11;
const EFAULT: i64 = 14;
const EBUSY: i64 = 16;
const EINVAL: i64 = 22;
const ENODEV: i64 = 19;
const ENOTTY: i64 = 25;
const ENOMEM: i64 = 12;
const EACCES: i64 = 13;
const ERANGE: i64 = 34;
const ENOSPC: i64 = 28;
const EBADR: i64 = 53;
const ENOBUFS: i64 = 105;
/// The request is made again after the signal. [`dispatch`] says so to the caller.
const ERESTARTSYS: i64 = 512;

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
const IOC_READ_WRITE: u32 = IOC_READ | IOC_WRITE;

fn ioc_size(cmd: u32) -> usize {
    ((cmd >> IOC_SIZESHIFT) & ((1 << IOC_SIZEBITS) - 1)) as usize
}
fn ioc_dir(cmd: u32) -> u32 {
    (cmd >> IOC_DIRSHIFT) & 0x3
}

/// V4L2 ioctl magic: `'V'`.
const V4L2_IOC_MAGIC: u32 = b'V' as u32;

/// The request `nr` of `videodev2.h`, whose argument has `size` bytes.
const fn vidioc(dir: u32, nr: u32, size: usize) -> u32 {
    (dir << IOC_DIRSHIFT)
        | ((size as u32) << IOC_SIZESHIFT)
        | (V4L2_IOC_MAGIC << IOC_TYPESHIFT)
        | (nr << IOC_NRSHIFT)
}

// ── VIDIOC_* numbers (videodev2.h) ─────────────────────────────────────────

const VIDIOC_QUERYCAP: u32 = vidioc(IOC_READ, 0, SZ_CAPABILITY);
const VIDIOC_ENUM_FMT: u32 = vidioc(IOC_READ_WRITE, 2, SZ_FMTDESC);
const VIDIOC_G_FMT: u32 = vidioc(IOC_READ_WRITE, 4, SZ_FORMAT);
const VIDIOC_S_FMT: u32 = vidioc(IOC_READ_WRITE, 5, SZ_FORMAT);
const VIDIOC_REQBUFS: u32 = vidioc(IOC_READ_WRITE, 8, SZ_REQUESTBUFFERS);
const VIDIOC_QUERYBUF: u32 = vidioc(IOC_READ_WRITE, 9, SZ_BUFFER);
const VIDIOC_QBUF: u32 = vidioc(IOC_READ_WRITE, 15, SZ_BUFFER);
const VIDIOC_EXPBUF: u32 = vidioc(IOC_READ_WRITE, 16, SZ_EXPORTBUFFER);
const VIDIOC_DQBUF: u32 = vidioc(IOC_READ_WRITE, 17, SZ_BUFFER);
const VIDIOC_STREAMON: u32 = vidioc(IOC_WRITE, 18, 4);
const VIDIOC_STREAMOFF: u32 = vidioc(IOC_WRITE, 19, 4);
const VIDIOC_G_PARM: u32 = vidioc(IOC_READ_WRITE, 21, SZ_STREAMPARM);
const VIDIOC_S_PARM: u32 = vidioc(IOC_READ_WRITE, 22, SZ_STREAMPARM);
const VIDIOC_ENUMINPUT: u32 = vidioc(IOC_READ_WRITE, 26, SZ_INPUT);
const VIDIOC_G_CTRL: u32 = vidioc(IOC_READ_WRITE, 27, SZ_CONTROL);
const VIDIOC_S_CTRL: u32 = vidioc(IOC_READ_WRITE, 28, SZ_CONTROL);
const VIDIOC_QUERYCTRL: u32 = vidioc(IOC_READ_WRITE, 36, SZ_QUERYCTRL);
const VIDIOC_QUERYMENU: u32 = vidioc(IOC_READ_WRITE, 37, SZ_QUERYMENU);
const VIDIOC_G_INPUT: u32 = vidioc(IOC_READ, 38, 4);
const VIDIOC_S_INPUT: u32 = vidioc(IOC_READ_WRITE, 39, 4);
const VIDIOC_CROPCAP: u32 = vidioc(IOC_READ_WRITE, 58, SZ_CROPCAP);
const VIDIOC_G_CROP: u32 = vidioc(IOC_READ_WRITE, 59, SZ_CROP);
const VIDIOC_TRY_FMT: u32 = vidioc(IOC_READ_WRITE, 64, SZ_FORMAT);
const VIDIOC_G_EXT_CTRLS: u32 = vidioc(IOC_READ_WRITE, 71, SZ_EXT_CONTROLS);
const VIDIOC_S_EXT_CTRLS: u32 = vidioc(IOC_READ_WRITE, 72, SZ_EXT_CONTROLS);
const VIDIOC_TRY_EXT_CTRLS: u32 = vidioc(IOC_READ_WRITE, 73, SZ_EXT_CONTROLS);
const VIDIOC_G_PRIORITY: u32 = vidioc(IOC_READ, 67, 4);
const VIDIOC_S_PRIORITY: u32 = vidioc(IOC_WRITE, 68, 4);
const VIDIOC_ENUM_FRAMESIZES: u32 = vidioc(IOC_READ_WRITE, 74, SZ_FRMSIZEENUM);
const VIDIOC_ENUM_FRAMEINTERVALS: u32 = vidioc(IOC_READ_WRITE, 75, SZ_FRMIVALENUM);
const VIDIOC_DQEVENT: u32 = vidioc(IOC_READ, 89, SZ_EVENT);
const VIDIOC_SUBSCRIBE_EVENT: u32 = vidioc(IOC_WRITE, 90, SZ_EVENT_SUBSCRIPTION);
const VIDIOC_UNSUBSCRIBE_EVENT: u32 = vidioc(IOC_WRITE, 91, SZ_EVENT_SUBSCRIPTION);
const VIDIOC_CREATE_BUFS: u32 = vidioc(IOC_READ_WRITE, 92, SZ_CREATE_BUFFERS);
const VIDIOC_PREPARE_BUF: u32 = vidioc(IOC_READ_WRITE, 93, SZ_BUFFER);
const VIDIOC_G_SELECTION: u32 = vidioc(IOC_READ_WRITE, 94, SZ_SELECTION);
const VIDIOC_QUERY_EXT_CTRL: u32 = vidioc(IOC_READ_WRITE, 103, SZ_QUERY_EXT_CTRL);

// ── V4L2 enums / flags (videodev2.h) ───────────────────────────────────────

const V4L2_BUF_TYPE_VIDEO_CAPTURE: u32 = 1;
const V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE: u32 = 9;
const V4L2_MEMORY_MMAP: u32 = 1;
const V4L2_MEMORY_USERPTR: u32 = 2;
const V4L2_MEMORY_DMABUF: u32 = 4;
const V4L2_FIELD_NONE: u32 = 1;
const V4L2_COLORSPACE_SRGB: u32 = 8;

const V4L2_CAP_VIDEO_CAPTURE: u32 = 0x0000_0001;
const V4L2_CAP_META_CAPTURE: u32 = 0x0080_0000;
const V4L2_CAP_STREAMING: u32 = 0x0400_0000;
const V4L2_CAP_EXT_PIX_FORMAT: u32 = 0x0020_0000;
const V4L2_CAP_DEVICE_CAPS: u32 = 0x8000_0000;

const V4L2_FMT_FLAG_COMPRESSED: u32 = 0x0001;
/// `V4L2_PIX_FMT_PRIV_MAGIC`: the fields after `pix.priv` are filled in.
const V4L2_PIX_FMT_PRIV_MAGIC: u32 = 0xfeed_cafe;

const V4L2_BUF_FLAG_MAPPED: u32 = 0x0000_0001;
const V4L2_BUF_FLAG_QUEUED: u32 = 0x0000_0002;
const V4L2_BUF_FLAG_DONE: u32 = 0x0000_0004;
const V4L2_BUF_FLAG_ERROR: u32 = 0x0000_0040;
const V4L2_BUF_FLAG_PREPARED: u32 = 0x0000_0400;
const V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC: u32 = 0x0000_2000;
/// The timestamp is that of the start of the exposure.
const V4L2_BUF_FLAG_TSTAMP_SRC_SOE: u32 = 0x0001_0000;
const V4L2_BUF_FLAG_REQUEST_FD: u32 = 0x0080_0000;

const V4L2_BUF_CAP_SUPPORTS_MMAP: u32 = 1 << 0;
const V4L2_BUF_CAP_SUPPORTS_USERPTR: u32 = 1 << 1;
const V4L2_BUF_CAP_SUPPORTS_DMABUF: u32 = 1 << 2;
const V4L2_BUF_CAP_SUPPORTS_ORPHANED_BUFS: u32 = 1 << 4;
const V4L2_BUF_CAP_SUPPORTS_MAX_NUM_BUFFERS: u32 = 1 << 7;
/// `vb2_set_flags_and_caps` for a queue like uvcvideo's.
const BUF_CAPS: u32 = V4L2_BUF_CAP_SUPPORTS_MMAP
    | V4L2_BUF_CAP_SUPPORTS_USERPTR
    | V4L2_BUF_CAP_SUPPORTS_DMABUF
    | V4L2_BUF_CAP_SUPPORTS_ORPHANED_BUFS;

/// `v4l2_captureparm.capability` — `V4L2_CAP_TIMEPERFRAME`.
const V4L2_CAP_TIMEPERFRAME: u32 = 0x1000;
/// `v4l2_captureparm.capturemode`.
const V4L2_MODE_HIGHQUALITY: u32 = 1;

const V4L2_FRMSIZE_TYPE_DISCRETE: u32 = 1;
const V4L2_FRMIVAL_TYPE_DISCRETE: u32 = 1;
const V4L2_FRMIVAL_TYPE_STEPWISE: u32 = 3;

const V4L2_INPUT_TYPE_CAMERA: u32 = 2;

const V4L2_SEL_TGT_CROP_DEFAULT: u32 = 1;
const V4L2_SEL_TGT_CROP_BOUNDS: u32 = 2;

const V4L2_CTRL_TYPE_INTEGER: u32 = 1;
const V4L2_CTRL_TYPE_BOOLEAN: u32 = 2;
const V4L2_CTRL_TYPE_MENU: u32 = 3;
const V4L2_CTRL_TYPE_CTRL_CLASS: u32 = 6;
const V4L2_CTRL_TYPE_BITMASK: u32 = 8;
/// The only compound type (`V4L2_CTRL_COMPOUND_TYPES`) that a camera has.
const V4L2_CTRL_TYPE_RECT: u32 = 0x0107;
const V4L2_CTRL_FLAG_NEXT_CTRL: u32 = 0x8000_0000;
const V4L2_CTRL_FLAG_NEXT_COMPOUND: u32 = 0x4000_0000;
/// `v4l2_queryctrl.flags`: the camera does not tell its limits.
pub const V4L2_CTRL_FLAG_DISABLED: u32 = 0x0001;
/// `v4l2_queryctrl.flags`: the control cannot be set.
pub const V4L2_CTRL_FLAG_READ_ONLY: u32 = 0x0004;
/// Another control has it, so setting it does nothing.
const V4L2_CTRL_FLAG_INACTIVE: u32 = 0x0010;
pub const V4L2_CTRL_FLAG_WRITE_ONLY: u32 = 0x0040;
/// `v4l2_queryctrl.flags`: the camera says itself what the limits are.
pub const V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX: u32 = 0x1000;
/// The value is in the memory of the program (`v4l2_ext_control::ptr`).
pub const V4L2_CTRL_FLAG_HAS_PAYLOAD: u32 = 0x0100;

/// `v4l2_ext_controls.which`, where it is no class of controls.
const V4L2_CTRL_WHICH_CUR_VAL: u32 = 0;
const V4L2_CTRL_WHICH_DEF_VAL: u32 = 0x0f00_0000;
const V4L2_CTRL_WHICH_REQUEST_VAL: u32 = 0x0f01_0000;
const V4L2_CTRL_WHICH_MIN_VAL: u32 = 0x0f02_0000;
const V4L2_CTRL_WHICH_MAX_VAL: u32 = 0x0f03_0000;
/// The most controls in a request.
const V4L2_CID_MAX_CTRLS: u32 = 1024;

// `enum v4l2_priority`.
const V4L2_PRIORITY_BACKGROUND: u32 = 1;
const V4L2_PRIORITY_DEFAULT: u32 = 2;
const V4L2_PRIORITY_RECORD: u32 = 3;

// Events (videodev2.h).
const V4L2_EVENT_ALL: u32 = 0;
const V4L2_EVENT_CTRL: u32 = 3;
const V4L2_EVENT_CTRL_CH_VALUE: u32 = 1 << 0;
const V4L2_EVENT_CTRL_CH_FLAGS: u32 = 1 << 1;
const V4L2_EVENT_SUB_FL_SEND_INITIAL: u32 = 1 << 0;
const V4L2_EVENT_SUB_FL_ALLOW_FEEDBACK: u32 = 1 << 1;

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

/// `v4l2_exportbuffer.flags` (asm-generic/fcntl.h).
const O_CLOEXEC: u32 = 0o2_000_000;
const O_ACCMODE: u32 = 3;

/// `VB2_MAX_FRAME`: the most buffers in a queue.
const MAX_BUFFERS: usize = 32;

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
/// `struct v4l2_pix_format`.
const SZ_PIX_FORMAT: usize = 48;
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
/// `v4l2_create_buffers`: index/count/memory, a `v4l2_format` at offset 16,
/// capabilities/flags/max_num_buffers + reserved[5].
const SZ_CREATE_BUFFERS: usize = 256;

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
const _: () = assert!(SZ_CREATE_BUFFERS == 16 + SZ_FORMAT + 32);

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
            // Nothing for MJPEG and other compressed formats.
            other => RawFormat::named(other).map_or(0, |raw| raw.bytes_per_line(self.width)),
        }
    }

    /// Maximum image size in bytes (`v4l2_pix_format.sizeimage`).
    ///
    /// 2 bytes a pixel for a compressed format; `frame_bytes` also looks at
    /// what the camera says.
    pub fn sizeimage(&self) -> u32 {
        let pixels = u64::from(self.width) * u64::from(self.height);
        let bytes = match self.fourcc {
            V4L2_PIX_FMT_NV12 => pixels.saturating_mul(3) / 2,
            V4L2_PIX_FMT_YUYV => pixels.saturating_mul(2),
            other => RawFormat::named(other)
                .map_or(pixels.saturating_mul(2), |raw| raw.frame_bytes(pixels)),
        };
        bytes.min(u64::from(u32::MAX)) as u32
    }
}

/// One frame descriptor of a format: a resolution and its intervals, which are
/// in units of 100 ns as the camera has them.
#[derive(Clone, Debug)]
pub struct FrameSize {
    /// UVC `bFrameIndex`.
    pub index: u8,
    pub width: u32,
    pub height: u32,
    /// The most bytes the camera says a frame has, 0 if it does not (UVC
    /// `dwMaxVideoFrameBufferSize`).
    pub max_frame_bytes: u32,
    pub default_interval: u32,
    /// The intervals there are; none for a continuous range.
    pub intervals: Vec<u32>,
    /// A continuous interval range, `(min, max, step)` (UVC
    /// `bFrameIntervalType` 0). `None` for a discrete list.
    pub continuous: Option<(u32, u32, u32)>,
}

/// `colorspace`, `xfer_func` and `ycbcr_enc` of `v4l2_pix_format`.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Colors(pub u32, pub u32, pub u32);

impl Colors {
    /// `uvc_colorspace`, `uvc_xfer_func` and `uvc_ycbcr_enc`: what a colour
    /// matching descriptor says, and sRGB where there is none.
    fn told(descriptor: Option<[u8; 3]>) -> Self {
        const COLORSPACES: [u32; 6] = [0, V4L2_COLORSPACE_SRGB, 5, 6, 1, 2];
        const XFER_FUNCS: [u32; 8] = [0, 1, 1, 1, 1, 4, 5, 2];
        const YCBCR_ENCS: [u32; 6] = [0, 2, 1, 1, 1, 8];
        let Some([primaries, transfer, matrix]) = descriptor else {
            return Colors(V4L2_COLORSPACE_SRGB, 0, 0);
        };
        let of = |table: &[u32], index: u8| table.get(usize::from(index)).copied().unwrap_or(0);
        Colors(
            of(&COLORSPACES, primaries),
            of(&XFER_FUNCS, transfer),
            of(&YCBCR_ENCS, matrix),
        )
    }
}

/// A supported pixel format for `VIDIOC_ENUM_FMT`.
#[derive(Clone, Debug)]
pub struct FmtEntry {
    /// UVC `bFormatIndex`.
    pub index: u8,
    pub fourcc: u32,
    pub description: String,
    pub compressed: bool,
    pub colors: Colors,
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
    /// The requests by which the camera tells the limits and the default, [`ASK_DEF`] and
    /// the like. The first request of a program that needs them has them sent. 0 if they
    /// stand here.
    pub asks: u8,
    /// Menu controls: item names indexed by value. Empty for other types.
    pub menu: &'static [&'static str],
    /// The bits of GET_INFO that no flag stands for: [`INFO_AUTO_UPDATE`] and
    /// [`INFO_ASYNCHRONOUS`].
    pub info: u8,
    /// Where the camera has it. `None` for a control of a node without a camera, whose
    /// value is `value`.
    pub place: Option<Place>,
}

/// `UVC_CONTROL_CAP_AUTOUPDATE`: the camera changes the control by itself.
pub const INFO_AUTO_UPDATE: u8 = 1 << 3;
/// `UVC_CONTROL_CAP_ASYNCHRONOUS`: the camera takes its time to set the control,
/// and says at its status endpoint when it has.
pub const INFO_ASYNCHRONOUS: u8 = 1 << 4;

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
            asks: 0,
            menu: &[],
            info: 0,
            place: None,
        }
    }

    /// This control as control `control` of the standard, in unit `unit`.
    pub fn of(mut self, unit: u8, control: ControlId) -> Self {
        self.place = Some(Place::standard(unit, control));
        self
    }

    /// `uvc_ctrl_clamp`: the value that the control gets for `value`. An integer goes to
    /// the nearest step and then into the limits, and a boolean is 0 or 1. An item that
    /// UVC does not give the menu is `ERANGE`, and one that this camera lacks `EINVAL`.
    /// `Err` carries the positive errno.
    pub fn validate(&self, value: i32) -> Result<i32, i64> {
        match self.ctrl_type {
            V4L2_CTRL_TYPE_MENU => {
                // The camera says which modes of the auto exposure it has.
                let told = standard_of(self) == Some(ControlId::AeMode);
                let items = if told { 0b1111 } else { self.menu_mask };
                let item = value as u32;
                if value < 0
                    || items == 0
                    || !(items.trailing_zeros()..=items.ilog2()).contains(&item)
                {
                    return Err(ERANGE);
                }
                if self.menu_mask & (1u64 << item) == 0 {
                    return Err(EINVAL);
                }
                Ok(value)
            }
            V4L2_CTRL_TYPE_BOOLEAN => Ok(value.clamp(0, 1)),
            V4L2_CTRL_TYPE_BITMASK => Ok(value & self.max),
            V4L2_CTRL_TYPE_RECT => Ok(value),
            _ => {
                let signed = standard_of(self).is_none_or(ControlId::is_signed);
                Ok(self.nearest(signed, value))
            }
        }
    }

    /// The nearest step to `value` within the limits. If these are the wrong way round,
    /// a value goes to one of them as with Linux's `clamp()`.
    fn nearest(&self, signed: bool, value: i32) -> i32 {
        let (min, max) = (self.min, self.max);
        let step = (self.step as u32).max(1);
        // `DIV_ROUND_CLOSEST` of numbers without a sign.
        let above = value.wrapping_sub(min) as u32;
        let steps = above.wrapping_add(step / 2) / step;
        let value = min.wrapping_add(steps.wrapping_mul(step) as i32);
        let (over, under) = if signed {
            (value >= max, value <= min)
        } else {
            (value as u32 >= max as u32, value as u32 <= min as u32)
        };
        match (over, under) {
            (true, _) => max,
            (false, true) => min,
            _ => value,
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

/// `uvc_map_get_name`: what V4L2 calls its standard control `id`.
pub fn control_name(id: u32) -> &'static str {
    names::control(id).unwrap_or("Unknown Control")
}

/// Future returned by a [`StreamOps`] hook. `Err` carries the positive
/// Linux errno the ioctl fails with (e.g. `EIO` when the device rejects
/// or cannot complete the streaming negotiation).
pub type StreamHookFuture = Pin<Box<dyn Future<Output = Result<(), i64>> + Send>>;

/// Future returned by [`StreamOps::probe`]: what the camera would stream, or
/// the positive Linux errno the ioctl fails with.
pub type ProbeHookFuture = Pin<Box<dyn Future<Output = Result<VsProbeCommit, i64>> + Send>>;

/// Hardware streaming hooks for a video device, installed by the class
/// driver that owns the hardware (e.g. the USB Video Class driver in
/// `narf-drivers-usb`) via
/// [`crate::devfs_bridge::set_stream_ops`].
///
/// The contract (see `drivers/usb/specification/spec.md` §3):
///
/// - `probe` asks the camera for a format, frame and interval of the node's
///   table and answers what it says it would stream (UVC VS PROBE), with
///   `max_video_frame_size` as `uvc_fixup_video_ctrl` corrects it. Nothing
///   that streams changes by it. It is awaited by `VIDIOC_TRY_FMT`,
///   `VIDIOC_S_FMT` and `VIDIOC_S_PARM`.
/// - `start` has the camera stream what it answered — for UVC: VS COMMIT,
///   endpoint configuration, `SET_INTERFACE` to the negotiated alternate
///   setting, and capture-pump start. It is awaited by `VIDIOC_STREAMON`
///   *before* the device is marked streaming; an `Err` fails the ioctl and
///   the device stays non-streaming (no silent black stream).
/// - `stop` reverses `start`: it requests the capture pump to stop and
///   releases the streaming alternate setting. It is awaited by
///   `VIDIOC_STREAMOFF` before the local buffer state is reset, and by
///   the last close of the streaming open; its result is ignored
///   (stream-off always completes locally).
///
/// Devices with no hooks keep the historical local-state-only
/// behaviour (synthetic/fixture nodes fed through `deliver_frame`).
#[derive(Copy, Clone, Debug)]
pub struct StreamOps {
    pub probe: fn(node: usize, wish: VsProbeCommit) -> ProbeHookFuture,
    pub start: fn(node: usize, control: VsProbeCommit) -> StreamHookFuture,
    pub stop: fn(node: usize) -> StreamHookFuture,
}

/// A change of a control that a file has not heard of yet (`v4l2_kevent`).
#[derive(Debug)]
struct EventRecord {
    seq: u32,
    /// When it happened.
    at_ns: u64,
    /// `struct v4l2_event_ctrl` in the 64 bytes of `v4l2_event.u`.
    payload: [u8; 64],
}

/// What a file wants to hear of one control (`v4l2_subscribed_event`). It is
/// told the last state alone, with all that changed since it asked last.
#[derive(Debug)]
struct Subscription {
    id: u32,
    /// Changes by the file itself count too.
    feedback: bool,
    pending: Option<EventRecord>,
}

/// What one open of a node has for itself (`struct v4l2_fh`): its events, and
/// its priority. Its lock is taken under the device's, not the other way round.
#[derive(Debug)]
pub struct FdEvents {
    subs: Vec<Subscription>,
    /// Number of the last event, the first being 1.
    seq: u32,
    /// `enum v4l2_priority`, see [`VideoDevice::opens`].
    pub(crate) priority: u32,
}

impl Default for FdEvents {
    fn default() -> Self {
        FdEvents {
            subs: Vec::new(),
            seq: 0,
            priority: V4L2_PRIORITY_DEFAULT,
        }
    }
}

impl FdEvents {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the file subscribed to control `id`.
    fn hears(&self, id: u32) -> bool {
        self.subs.iter().any(|sub| sub.id == id)
    }

    /// Whether the file subscribed to any event.
    pub fn has_subscriptions(&self) -> bool {
        !self.subs.is_empty()
    }

    /// `true` when there is an event to dequeue (drives `POLL_PRI`).
    pub fn has_events(&self) -> bool {
        self.subs.iter().any(|sub| sub.pending.is_some())
    }

    /// `v4l2_event_queue_fh`: control `id` changed. `own` says that the file
    /// changed it.
    fn queue(&mut self, id: u32, mut payload: [u8; 64], own: bool) {
        let Some(sub) = self.subs.iter_mut().find(|sub| sub.id == id) else {
            return;
        };
        if own && !sub.feedback {
            return;
        }
        if let Some(old) = &sub.pending {
            // `v4l2_ctrl_replace`.
            let changes = rd_u32(&old.payload, 0) | rd_u32(&payload, 0);
            wr_u32(&mut payload, 0, changes);
        }
        self.seq = self.seq.wrapping_add(1);
        sub.pending = Some(EventRecord {
            seq: self.seq,
            at_ns: narf_time::monotonic_ns(),
            payload,
        });
    }

    /// The oldest event, the control it is about, and how many there are
    /// after it.
    fn dequeue(&mut self) -> Option<(u32, EventRecord, u32)> {
        // Numbers go round, so the oldest is the one furthest back.
        let last = self.seq;
        let age = |sub: &&mut Subscription| {
            let event = sub.pending.as_ref();
            event.map(|event| last.wrapping_sub(event.seq))
        };
        let waiting = self.subs.iter_mut().filter(|sub| sub.pending.is_some());
        let sub = waiting.max_by_key(age)?;
        let (id, event) = (sub.id, sub.pending.take()?);
        let left = self.subs.iter().filter(|sub| sub.pending.is_some());
        Some((id, event, left.count() as u32))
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

/// One buffer of the capture queue (`vb2_v4l2_buffer`).
#[derive(Debug)]
pub struct V4l2Buffer {
    /// Physical frames backing this buffer, in order: those of `own`, the
    /// pages of `pins` or the exporter's of `import`. Empty while there is no
    /// memory, and for a dma-buf that its exporter writes.
    pub frames: Vec<PhysFrame>,
    /// Where in the first of `frames` the buffer starts.
    offset: usize,
    /// `v4l2_buffer.length`.
    pub length: u32,
    /// The least that memory which an application brings must have.
    min_length: u32,
    /// Bytes filled by the last capture into this buffer.
    pub bytesused: u32,
    /// Capture sequence number stamped when the buffer is filled.
    pub sequence: u32,
    /// Monotonic capture timestamp in nanoseconds, stamped when filled.
    pub timestamp_ns: u64,
    /// Queue state.
    pub state: QState,
    /// Its memory is ready for a capture (`vb2_buffer::prepared`).
    prepared: bool,
    /// Its place in the queue. The buffer that was queued first is filled
    /// first and dequeued first.
    turn: u64,
    /// Memory model: `V4L2_MEMORY_MMAP` / `USERPTR` / `DMABUF`.
    pub memory: u32,
    /// `v4l2_buffer.m`: the cookie to `mmap()` the buffer with, the address of
    /// a USERPTR buffer or the descriptor of a DMABUF buffer.
    m: u64,
    /// The memory of an MMAP buffer.
    pub own: Option<Arc<PoolFrames>>,
    /// The pages of a USERPTR buffer.
    pub(crate) pins: Vec<UserPagePin>,
    /// The dma-buf that a DMABUF buffer captures into.
    import: Option<Import>,
    /// The last frame is damaged, or did not get into the buffer
    /// (`VB2_BUF_STATE_ERROR`).
    pub(crate) failed: bool,
}

/// `frames` as a list, if there is memory for it.
fn frame_list(frames: impl ExactSizeIterator<Item = PhysFrame>) -> Option<Vec<PhysFrame>> {
    let mut list = Vec::new();
    list.try_reserve_exact(frames.len()).ok()?;
    list.extend(frames);
    Some(list)
}

/// The memory of one MMAP buffer (vb2's `plane.mem_priv`). It goes with its
/// last user, be that the pool, a mapping or an exported dma-buf.
#[derive(Debug)]
pub struct PoolFrames(Vec<PhysFrame>);

impl PoolFrames {
    /// Room for `pages` pages, if there is as much RAM as that at all (`vmalloc`).
    fn with_room(pages: usize) -> Option<Self> {
        if pages > narf_memory::frame::stats().total {
            return None;
        }
        let mut pool = Self(Vec::new());
        pool.0.try_reserve_exact(pages).ok()?;
        Some(pool)
    }

    /// Add `pages` zeroed pages, for which there is room. `false` if there is no
    /// memory for them.
    fn grow(&mut self, pages: usize) -> bool {
        for _ in 0..pages {
            narf_memory::reclaim::make_room_first(narf_memory::reclaim::RoomFor::Task);
            let Ok(frame) = alloc_frame_above_min() else {
                return false;
            };
            // SAFETY: the frame is new and nobody else's; its direct-map
            // pointer is a writable kernel VA for the whole page.
            unsafe {
                core::ptr::write_bytes(frame.start_address().kernel_mut_ptr::<u8>(), 0, PAGE);
            }
            self.0.push(frame);
        }
        true
    }

    /// The memory of a buffer of `length` bytes. `cleared` counts the pages since
    /// others got to run.
    async fn alloc(length: u32, cleared: &mut usize) -> Option<Self> {
        const AT_ONCE: usize = 4096;
        let pages = (length as usize).div_ceil(PAGE);
        let mut pool = Self::with_room(pages)?;
        while pool.0.len() < pages {
            if *cleared >= AT_ONCE {
                *cleared = 0;
                narf_scheduler::yield_now().await;
            }
            let now = (pages - pool.0.len()).min(AT_ONCE - *cleared);
            if !pool.grow(now) {
                return None;
            }
            *cleared += now;
        }
        Some(pool)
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
    _file: TcbArc<dyn FileOps>,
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
/// `None` for one that is shorter, and one whose memory the kernel cannot
/// write.
async fn import_dmabuf(file: TcbArc<dyn FileOps>, len: usize) -> Option<(Vec<PhysFrame>, Import)> {
    if file.stat().size < len as u64 {
        return None;
    }
    let map = match file.dma_buf_vmap() {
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

impl VideoDevice {
    /// What the application that mapped `control` said of it.
    fn mapping_of(&self, control: &ControlState) -> Option<Arc<Mapping>> {
        self.mappings.iter().find(|m| m.is(control)).cloned()
    }

    /// The `enum v4l2_buf_type` of the node's queue.
    pub(crate) fn buf_type(&self) -> u32 {
        match self.meta {
            Some(_) => meta::V4L2_BUF_TYPE_META_CAPTURE,
            None => V4L2_BUF_TYPE_VIDEO_CAPTURE,
        }
    }
}

impl V4l2Buffer {
    /// The buffer at `index` of a queue, of `length` bytes. An MMAP buffer has the
    /// memory `pool`; the others get theirs with QBUF. `None` if there is no
    /// memory for it.
    fn new(index: usize, memory: u32, length: u32, pool: Option<PoolFrames>) -> Option<Self> {
        let mut own = None;
        let mut frames = Vec::new();
        if let Some(pool) = pool {
            frames = frame_list(pool.0.iter().copied())?;
            own = Some(Arc::new(pool));
        }
        Some(V4l2Buffer {
            frames,
            offset: 0,
            length,
            min_length: length,
            bytesused: 0,
            sequence: 0,
            timestamp_ns: 0,
            state: QState::Dequeued,
            prepared: false,
            turn: 0,
            memory,
            // `__setup_offsets`: a cookie that says which buffer it is.
            m: if own.is_some() {
                (index << 15) as u64
            } else {
                0
            },
            own,
            pins: Vec::new(),
            import: None,
            failed: false,
        })
    }

    /// Give the buffer back to userspace without a frame.
    pub(crate) fn cancel(&mut self) {
        self.state = QState::Dequeued;
        self.prepared = false;
        self.failed = false;
    }

    /// `__vb2_buf_userptr_put` and `__vb2_buf_dmabuf_put` after new memory was
    /// refused: the buffer has none. The caller lets go of what it had without the
    /// device lock, see [`Import`].
    fn give_up_memory(&mut self) -> Memory {
        if self.memory == V4L2_MEMORY_DMABUF && self.import.is_none() {
            return Memory::default();
        }
        Memory {
            m: core::mem::take(&mut self.m),
            offset: core::mem::take(&mut self.offset),
            length: core::mem::take(&mut self.length),
            frames: core::mem::take(&mut self.frames),
            pins: core::mem::take(&mut self.pins),
            import: self.import.take(),
        }
    }

    /// Whether the memory is somebody else's dma-buf.
    pub(crate) fn is_imported(&self) -> bool {
        self.import.is_some()
    }

    /// `vb2_buffer_in_use`: whether anybody but the pool uses the memory.
    fn mapped(&self) -> bool {
        self.own
            .as_ref()
            .is_some_and(|own| Arc::strong_count(own) > 1)
    }

    /// Record a captured frame: straight into the buffer's pages, unless the
    /// exporter of a dma-buf does it. Returns the number of bytes recorded
    /// (`bytesused`), or `None` if they could not be written.
    fn fill(&mut self, data: &[u8]) -> Option<u32> {
        let total = data.len().min(self.length as usize);
        let mut rest = &data[..total];
        if let Some(map) = self.import.as_ref().and_then(|import| import.map.as_ref()) {
            return map.write(0, rest).ok().map(|()| total as u32);
        }
        let mut offset = self.offset;
        for frame in &self.frames {
            if rest.is_empty() {
                break;
            }
            let (now, later) = rest.split_at(rest.len().min(PAGE - offset));
            let page = frame.start_address().kernel_mut_ptr::<u8>();
            // SAFETY: `frame` is a 4 KiB frame that this buffer keeps; its
            // direct-map pointer is a valid, writable kernel VA for the whole
            // page, and `offset + now.len() <= PAGE`. The source is kernel
            // memory of the capture, which does not overlap.
            unsafe { core::ptr::copy_nonoverlapping(now.as_ptr(), page.add(offset), now.len()) };
            rest = later;
            offset = 0;
        }
        rest.is_empty().then_some(total as u32)
    }
}

// ── Default device capabilities ────────────────────────────────────────────

/// Default format table for a camera that has not published real descriptors
/// yet: YUYV 640×480 / 1280×720 and MJPEG 1280×720 / 1920×1080, all at 30 fps.
pub fn default_formats() -> Vec<FmtEntry> {
    let size = |index, width, height, intervals| FrameSize {
        index,
        width,
        height,
        max_frame_bytes: 0,
        default_interval: DEFAULT_FRAME_INTERVAL,
        intervals,
        continuous: None,
    };
    let format = |index, fourcc, description: &str, compressed, sizes| FmtEntry {
        index,
        fourcc,
        description: String::from(description),
        compressed,
        colors: Colors::told(None),
        sizes,
    };
    let fps30 = || vec![DEFAULT_FRAME_INTERVAL];
    vec![
        format(
            1,
            V4L2_PIX_FMT_YUYV,
            "YUYV 4:2:2",
            false,
            vec![
                size(1, 640, 480, vec![DEFAULT_FRAME_INTERVAL, 666_666]),
                size(2, 1280, 720, fps30()),
            ],
        ),
        format(
            2,
            V4L2_PIX_FMT_MJPEG,
            "Motion-JPEG",
            true,
            vec![size(1, 1280, 720, fps30()), size(2, 1920, 1080, fps30())],
        ),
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
    // The fourcc itself comes from the shared codec.
    let shared = p.v4l2_fourcc()?;
    let entry = match p {
        PixelFmt::Yuyv => (V4L2_PIX_FMT_YUYV, "YUYV 4:2:2", false),
        PixelFmt::Nv12 => (V4L2_PIX_FMT_NV12, "Y/UV 4:2:0", false),
        PixelFmt::Mjpeg => (V4L2_PIX_FMT_MJPEG, "Motion-JPEG", true),
        PixelFmt::Raw(raw) => (raw.fourcc, raw.description, false),
        PixelFmt::FrameBased => (fourcc(b'H', b'2', b'6', b'4'), "H.264", true),
        PixelFmt::Hevc => (fourcc(b'H', b'E', b'V', b'C'), "HEVC", true),
        PixelFmt::Dv => (fourcc(b'd', b'v', b's', b'd'), "1394", true),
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

/// `v4l2_fraction_to_interval`: `numerator / denominator` seconds in units of
/// 100 ns, and the longest interval for a fraction that is none.
pub fn fraction_to_interval(numerator: u32, denominator: u32) -> u32 {
    if denominator == 0 {
        return u32::MAX;
    }
    let interval = u64::from(numerator) * 10_000_000 / u64::from(denominator);
    interval.min(u64::from(u32::MAX)) as u32
}

/// 30 frames in a second.
pub const DEFAULT_FRAME_INTERVAL: u32 = 333_333;

/// `uvc_try_frame_interval`: the interval a frame size supports nearest
/// `want`. A discrete list, which cameras sort, is walked for as long as it comes
/// closer (the later one on a tie). A continuous range answers the nearest step from
/// its start, up to its end; what is asked for before the start is the camera's to
/// correct.
pub fn nearest_frame_interval(size: &FrameSize, want: u32) -> u32 {
    if let Some((min, max, step)) = size.continuous {
        let step = step.max(1);
        let steps = want.wrapping_sub(min).wrapping_add(step / 2) / step;
        return steps.wrapping_mul(step).wrapping_add(min).min(max);
    }
    let (mut nearest, mut distance) = (size.default_interval, u32::MAX);
    for &interval in &size.intervals {
        if interval.abs_diff(want) > distance {
            break;
        }
        (nearest, distance) = (interval, interval.abs_diff(want));
    }
    nearest
}

/// What to ask a camera for to get frames of `size` in `format`: those three
/// alone, everything else is for it to say.
fn wish(format: &FmtEntry, size: &FrameSize, interval: u32) -> VsProbeCommit {
    VsProbeCommit {
        hint: 1,
        format_index: format.index,
        frame_index: size.index,
        frame_interval: nearest_frame_interval(size, interval),
        ..Default::default()
    }
}

/// The format and frame that `control` names.
fn named<'t>(
    formats: &'t [FmtEntry],
    control: &VsProbeCommit,
) -> Option<(&'t FmtEntry, &'t FrameSize)> {
    let format = formats.iter().find(|f| f.index == control.format_index)?;
    let mut sizes = format.sizes.iter();
    let size = sizes.find(|s| s.index == control.frame_index)?;
    Some((format, size))
}

/// What a camera would answer that takes `wish` as it is and says no more than
/// its descriptors do.
fn agreed(formats: &[FmtEntry], mut wish: VsProbeCommit) -> VsProbeCommit {
    if let Some((format, size)) = named(formats, &wish) {
        wish.max_video_frame_size = frame_bytes(format, size);
    }
    wish
}

/// The format a node of `formats` starts with, as an application sees it and
/// as the camera is asked for it. A camera that has said what it streams by
/// default starts with that (`uvc_video_init`).
pub(crate) fn initial_format(
    formats: &[FmtEntry],
    told: Option<VsProbeCommit>,
) -> (PixFormat, VsProbeCommit) {
    let told = told.filter(|control| named(formats, control).is_some());
    let first = || {
        let format = formats.first()?;
        let size = format.sizes.first()?;
        Some(agreed(formats, wish(format, size, size.default_interval)))
    };
    let control = told.or_else(first).unwrap_or_default();
    let format = named(formats, &control).map(|(format, size)| pix_format(format, size));
    (format.unwrap_or_else(default_pix_format), control)
}

fn pix_format(format: &FmtEntry, size: &FrameSize) -> PixFormat {
    PixFormat {
        width: size.width,
        height: size.height,
        fourcc: format.fourcc,
    }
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
            let continuous = match (fm.continuous_min, fm.continuous_max) {
                (Some(min), Some(max)) if fm.frame_intervals.is_empty() && min <= max => {
                    Some((min, max, fm.continuous_step.unwrap_or(0)))
                }
                _ => None,
            };
            sizes.push(FrameSize {
                index: fm.frame_index,
                width: fm.width as u32,
                height: fm.height as u32,
                max_frame_bytes: fm.max_frame_bytes,
                default_interval: fm.default_frame_interval,
                intervals: fm.frame_intervals.clone(),
                continuous,
            });
        }
        if sizes.is_empty() {
            continue;
        }
        out.push(FmtEntry {
            index: f.format_index,
            fourcc: fourcc_val,
            description: String::from(desc),
            compressed,
            colors: Colors::told(f.color),
            sizes,
        });
    }
    out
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
        .filter(|b| b.m == offset)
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
        if g.streaming {
            g.stats.stop(narf_time::monotonic_ns());
        }
        let stop = ops.map(|ops| (ops.stop, g.index));
        g.cancel_queue();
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
fn is_queue_request(cmd: u32) -> bool {
    matches!(
        cmd,
        VIDIOC_S_FMT
            | VIDIOC_REQBUFS
            | VIDIOC_CREATE_BUFS
            | VIDIOC_PREPARE_BUF
            | VIDIOC_QBUF
            | VIDIOC_EXPBUF
            | VIDIOC_DQBUF
            | VIDIOC_STREAMON
            | VIDIOC_STREAMOFF
    )
}

/// The requests that change the queue, but for DQBUF, which may wait, or that ask
/// the camera for a format. They go one at a time ([`VideoDevice::queue_lock`]).
fn changes_queue(cmd: u32) -> bool {
    matches!(
        cmd,
        VIDIOC_S_FMT
            | VIDIOC_TRY_FMT
            | VIDIOC_S_PARM
            | VIDIOC_REQBUFS
            | VIDIOC_CREATE_BUFS
            | VIDIOC_PREPARE_BUF
            | VIDIOC_QBUF
            | VIDIOC_STREAMON
            | VIDIOC_STREAMOFF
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
    /// The length of `memory`, which `stat` tells without a look at it.
    byte_len: usize,
    /// `O_ACCMODE` of the flags it was exported with.
    access: u32,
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
            blocks: (self.byte_len / 512) as u64,
            mode: Mode {
                file_type: FileType::Special,
                perms: 0o600,
            },
            mtime_cycles: 0,
        }
    }

    /// Alias the capture buffer's frames into the importer's address space.
    fn mmap_frames(&self, offset: u64, len: usize) -> Result<Vec<u64>, FsError> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
        let off = offset as usize;
        let end = off.checked_add(len);
        if off % PAGE != 0 || end.is_none_or(|end| end > self.byte_len) {
            return Err(FsError::InvalidData);
        }
        let start = off / PAGE;
        let pages = len.div_ceil(PAGE);
        Ok(self
            .memory
            .0
            .iter()
            .skip(start)
            .take(pages)
            .map(|f| f.start_address().raw())
            .collect())
    }

    /// Writable only if it was exported so.
    fn mmap_max_prot(&self, _offset: u64) -> u32 {
        const PROT_WRITE: u32 = 2;
        if self.access == 0 {
            7 & !PROT_WRITE
        } else {
            7
        }
    }

    /// A mapping keeps the frames, past this fd and past the pool.
    fn mmap_lifetime(&self, _offset: u64, _len: usize) -> Option<Arc<dyn MmapLifetime>> {
        let _instance_scope =
            narf_filesystem::ioctl_domain::enter_instance(narf_lib::id::DomainId::DRIVER_2);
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
    let (index, plane) = (rd_u32(b, 4) as usize, rd_u32(b, 8));
    let flags = rd_u32(b, 12);
    if rd_u32(b, 0) != V4L2_BUF_TYPE_VIDEO_CAPTURE
        || plane != 0
        || flags & !(O_CLOEXEC | O_ACCMODE) != 0
    {
        return Ok(errno(EINVAL));
    }
    // `vb2_core_expbuf`: an imported buffer is its exporter's to export.
    let own = dev.lock().buffers.get(index).and_then(|b| b.own.clone());
    let Some(memory) = own else {
        return Ok(errno(EINVAL));
    };
    // Shared header: installed into the caller's fd table.
    let dmabuf = narf_filesystem::ioctl_domain::shared_file(VideoDmaBuf {
        byte_len: memory.0.len() * PAGE,
        memory,
        access: flags & O_ACCMODE,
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
/// direction and the handler succeeded). A 32-bit caller's structures are
/// converted on the way ([`compat32`]).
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
    // In a box of its own: it is too large to be moved about on the stack.
    let request = Box::pin(async move {
        // An unplugged camera answers nothing (v4l2-dev.c: `v4l2_ioctl`
        // returns -ENODEV once the video device is unregistered).
        if dev.lock().disconnected {
            return Ok(errno(ENODEV));
        }
        // `v4l2_translate_cmd`
        let asked = cmd;
        let cmd = if ctx.in_compat_syscall() {
            compat32::translate(asked)
        } else {
            asked
        };
        let asks_camera = asks_camera(cmd) && dev.lock().meta.is_none();
        let _use = asks_camera.then(|| CameraUse::of(&dev));
        // The nodes of a chain have their controls together.
        let chain = controls_of(&dev);
        if let Some(answer) = extension_unit::ctrl_query(&chain, cmd, arg, ctx).await? {
            return Ok(answer);
        }
        if let Some(answer) = control_map::ctrl_map(&chain, cmd, arg, ctx).await? {
            return Ok(answer);
        }
        let dir = ioc_dir(cmd);
        let mut buf = vec![0u8; ioc_size(cmd)];
        if dir & IOC_WRITE != 0 {
            let input = copied_in(cmd);
            if cmd == asked {
                ctx.read(arg, &mut buf[..input])?;
            } else {
                let read = compat32::get(ctx, arg, asked, &mut buf)?;
                if read != 0 {
                    return Ok(read);
                }
                buf[input..].fill(0);
            }
        }
        let refused = check_array(ctx, cmd, &buf)?;
        if refused != 0 {
            return Ok(refused);
        }

        if dev.lock().meta.is_some() && !meta::knows(cmd) {
            return Ok(errno(ENOTTY));
        }

        if is_control_request(cmd) {
            wait_for_controls(&chain).await;
        }
        let queue_lock = dev.lock().queue_lock.clone();
        let turn = if changes_queue(cmd) {
            let lock = interruptible(queue_lock.lock()).await;
            Some(lock.ok_or(FsError::Restart)?)
        } else {
            None
        };
        // `__video_do_ioctl` looks again once it has the lock.
        if turn.is_some() && dev.lock().disconnected {
            return Ok(errno(ENODEV));
        }
        if needs_priority(cmd) {
            // `v4l2_prio_check`: somebody more important has the node open.
            let own = events.lock().priority;
            if own < dev.lock().highest_priority() {
                return Ok(errno(EBUSY));
            }
        }
        if is_queue_request(cmd) {
            wait_for_release(&dev).await;
        }
        let ret = if is_control_request(cmd) {
            handle_control(&chain, cmd, &mut buf, ctx, &events).await?
        } else {
            handle(&dev, cmd, &mut buf, ctx, &events).await?
        };
        // The caller's memory may take a while to come.
        drop(turn);
        if ret == errno(ERESTARTSYS) {
            return Err(FsError::Restart);
        }

        let answers = ret == 0 || is_ext_ctrls(cmd) && ret != errno(ENOTTY);
        if dir & IOC_READ != 0 && answers {
            if cmd == asked {
                ctx.write(arg, &buf)?;
            } else {
                compat32::put(ctx, arg, asked, &buf)?;
            }
        }
        Ok::<u64, FsError>(ret)
    });
    // The capture pump fills the buffers that a request sets up, and the
    // class driver takes the device away: what a request leaves in the
    // device is shared memory.
    Box::pin(narf_lib::shared_alloc::SharedAllocFuture::new(request))
}

/// `uvc_v4l2_unlocked_ioctl`: the requests that may ask the camera for something.
/// Streaming is a use of its own.
fn asks_camera(cmd: u32) -> bool {
    matches!(
        cmd,
        control_map::UVCIOC_CTRL_MAP
            | control_map::UVCIOC_CTRL_MAP32
            | extension_unit::UVCIOC_CTRL_QUERY
            | extension_unit::UVCIOC_CTRL_QUERY32
            | VIDIOC_G_CTRL
            | VIDIOC_G_EXT_CTRLS
            | VIDIOC_G_INPUT
            | VIDIOC_QUERYCTRL
            | VIDIOC_QUERYMENU
            | VIDIOC_QUERY_EXT_CTRL
            | VIDIOC_S_CTRL
            | VIDIOC_S_EXT_CTRLS
            | VIDIOC_S_FMT
            | VIDIOC_S_INPUT
            | VIDIOC_S_PARM
            | VIDIOC_TRY_EXT_CTRLS
            | VIDIOC_TRY_FMT
    )
}

/// The requests with `INFO_FL_ALWAYS_COPY` that a camera has: the application
/// gets `error_idx` when they fail.
fn is_ext_ctrls(cmd: u32) -> bool {
    matches!(
        cmd,
        VIDIOC_G_EXT_CTRLS | VIDIOC_S_EXT_CTRLS | VIDIOC_TRY_EXT_CTRLS
    )
}

/// `INFO_FL_CLEAR`: how much of its structure a request takes from the caller.
/// The rest is for the answer and starts as zeros.
fn copied_in(cmd: u32) -> usize {
    match cmd {
        VIDIOC_QUERYBUF => 76,               // up to length
        VIDIOC_EXPBUF => 16,                 // up to flags
        VIDIOC_G_PARM => 4,                  // type
        VIDIOC_ENUMINPUT => 4,               // index
        VIDIOC_G_CTRL => 4,                  // id
        VIDIOC_QUERYCTRL => 4,               // id
        VIDIOC_QUERY_EXT_CTRL => 4,          // id
        VIDIOC_QUERYMENU => 8,               // up to index
        VIDIOC_CROPCAP | VIDIOC_G_CROP => 4, // type
        VIDIOC_G_SELECTION => 28,            // up to r
        VIDIOC_ENUM_FRAMESIZES => 8,         // up to pixel_format
        VIDIOC_ENUM_FRAMEINTERVALS => 16,    // up to height
        _ => ioc_size(cmd),
    }
}

/// `check_array_args`: the array that the structure `b` of a request points to
/// has a limit, and has to be there. The planes of a multi-planar buffer are looked
/// at before the queue, which has none, refuses the buffer. [`ext_ctrls`] reads the
/// controls itself.
fn check_array(ctx: &dyn IoctlContext, cmd: u32, b: &[u8]) -> Result<u64, FsError> {
    const VIDEO_MAX_PLANES: usize = 8;
    if is_ext_ctrls(cmd) && rd_u32(b, 4) > V4L2_CID_MAX_CTRLS {
        return Ok(errno(EINVAL));
    }
    if matches!(
        cmd,
        VIDIOC_PREPARE_BUF | VIDIOC_QUERYBUF | VIDIOC_QBUF | VIDIOC_DQBUF
    ) && matches!(rd_u32(b, 4), 9 | 10)
    {
        let planes = rd_u32(b, 72) as usize;
        if planes > VIDEO_MAX_PLANES {
            return Ok(errno(EINVAL));
        }
        // `struct v4l2_plane`, and `struct v4l2_plane32`.
        let size = if ctx.in_compat_syscall() { 60 } else { 64 };
        if planes != 0 {
            ctx.read(rd_u64(b, 64), &mut vec![0u8; planes * size])?;
        }
    }
    Ok(0)
}

/// The requests with `INFO_FL_PRIO`: those that change what others see.
fn needs_priority(cmd: u32) -> bool {
    matches!(
        cmd,
        VIDIOC_S_FMT
            | VIDIOC_REQBUFS
            | VIDIOC_CREATE_BUFS
            | VIDIOC_STREAMON
            | VIDIOC_STREAMOFF
            | VIDIOC_S_PARM
            | VIDIOC_S_CTRL
            | VIDIOC_S_EXT_CTRLS
            | VIDIOC_S_INPUT
            | VIDIOC_S_PRIORITY
    )
}

/// `v4l_s_priority` for the file that `events` belongs to.
fn s_priority(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    events: &IrqSafeSpinLock<FdEvents>,
) -> u64 {
    let new = rd_u32(b, 0);
    if !(V4L2_PRIORITY_BACKGROUND..=V4L2_PRIORITY_RECORD).contains(&new) {
        return errno(EINVAL);
    }
    let opens = dev.lock().opens.clone();
    let mut opens = opens.lock();
    let old = core::mem::replace(&mut events.lock().priority, new);
    opens[old as usize] = opens[old as usize].saturating_sub(1);
    opens[new as usize] += 1;
    0
}

/// The requests that read or change the control list.
fn is_control_request(cmd: u32) -> bool {
    matches!(
        cmd,
        VIDIOC_G_CTRL
            | VIDIOC_S_CTRL
            | VIDIOC_QUERYCTRL
            | VIDIOC_QUERY_EXT_CTRL
            | VIDIOC_QUERYMENU
            | VIDIOC_G_EXT_CTRLS
            | VIDIOC_S_EXT_CTRLS
            | VIDIOC_TRY_EXT_CTRLS
            | VIDIOC_SUBSCRIBE_EVENT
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

/// Run one request of [`is_control_request`], for which `dev` is the node that has the
/// controls of the chain ([`controls_of`]).
async fn handle_control(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    cmd: u32,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> Result<u64, FsError> {
    Ok(match cmd {
        VIDIOC_G_CTRL => one_ctrl(dev, b, ctx, ExtCtrlOp::Get, events).await,
        VIDIOC_S_CTRL => one_ctrl(dev, b, ctx, ExtCtrlOp::Set, events).await,
        VIDIOC_QUERYCTRL => queryctrl(dev, b).await,
        VIDIOC_QUERY_EXT_CTRL => query_ext_ctrl(dev, b).await,
        VIDIOC_QUERYMENU => querymenu(dev, b).await,
        VIDIOC_G_EXT_CTRLS => ext_ctrls(dev, b, ctx, ExtCtrlOp::Get, events).await?,
        VIDIOC_S_EXT_CTRLS => ext_ctrls(dev, b, ctx, ExtCtrlOp::Set, events).await?,
        VIDIOC_TRY_EXT_CTRLS => ext_ctrls(dev, b, ctx, ExtCtrlOp::Try, events).await?,
        VIDIOC_SUBSCRIBE_EVENT => subscribe_event(dev, b, events).await,
        _ => errno(ENOTTY),
    })
}

/// Run one request against the staging buffer `b`, which has already been
/// copied in (if the command carries a write direction). The handler fills `b`
/// in place for copy-out.
async fn handle(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    cmd: u32,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> Result<u64, FsError> {
    // `check_fmt`: a node has one queue, the single-planar one for video.
    let own_type = dev.lock().buf_type();
    let buf_type = match cmd {
        VIDIOC_ENUM_FMT | VIDIOC_QUERYBUF | VIDIOC_PREPARE_BUF | VIDIOC_QBUF | VIDIOC_DQBUF
        | VIDIOC_REQBUFS => 4,
        VIDIOC_CREATE_BUFS => 16,
        VIDIOC_G_FMT | VIDIOC_S_FMT | VIDIOC_TRY_FMT | VIDIOC_G_PARM | VIDIOC_S_PARM
        | VIDIOC_CROPCAP | VIDIOC_G_SELECTION => 0,
        _ => usize::MAX,
    };
    if buf_type != usize::MAX {
        // `v4l_g_selection` and `v4l_cropcap` take the multi-planar type for the
        // other one, and leave it in the answer.
        let either = matches!(cmd, VIDIOC_CROPCAP | VIDIOC_G_SELECTION);
        match rd_u32(b, buf_type) {
            asked if asked == own_type => {}
            V4L2_BUF_TYPE_VIDEO_CAPTURE_MPLANE if either => {}
            _ => return Ok(errno(EINVAL)),
        }
    }
    // `vb2_ioctl_qbuf` and its like. QUERYBUF is for everybody, and REQBUFS and
    // CREATE_BUFS look at their arguments first.
    if matches!(
        cmd,
        VIDIOC_PREPARE_BUF
            | VIDIOC_QBUF
            | VIDIOC_EXPBUF
            | VIDIOC_DQBUF
            | VIDIOC_STREAMON
            | VIDIOC_STREAMOFF
    ) && is_busy(&dev.lock(), events)
    {
        return Ok(errno(EBUSY));
    }
    Ok(match cmd {
        VIDIOC_QUERYCAP => query_cap(dev, b),
        VIDIOC_ENUM_FMT | VIDIOC_G_FMT | VIDIOC_S_FMT | VIDIOC_TRY_FMT
            if own_type == meta::V4L2_BUF_TYPE_META_CAPTURE =>
        {
            meta::format(dev, cmd, b)
        }
        VIDIOC_ENUM_FMT => enum_fmt(dev, b),
        VIDIOC_G_FMT => g_fmt(dev, b),
        VIDIOC_S_FMT => s_fmt(dev, b, true).await,
        VIDIOC_TRY_FMT => s_fmt(dev, b, false).await,
        VIDIOC_ENUM_FRAMESIZES => enum_framesizes(dev, b),
        VIDIOC_ENUM_FRAMEINTERVALS => enum_frameintervals(dev, b),
        VIDIOC_REQBUFS => reqbufs(dev, b, events).await,
        VIDIOC_CREATE_BUFS => create_bufs(dev, b, events).await,
        VIDIOC_QUERYBUF => querybuf(dev, b),
        VIDIOC_PREPARE_BUF => prepare_buf(dev, b, ctx).await,
        VIDIOC_QBUF => qbuf(dev, b, ctx).await,
        VIDIOC_EXPBUF => expbuf(dev, b, ctx)?,
        VIDIOC_DQBUF => dqbuf(dev, b, ctx).await?,
        VIDIOC_STREAMON => streamon(dev, b, true).await,
        VIDIOC_STREAMOFF => streamon(dev, b, false).await,
        VIDIOC_G_PARM => g_parm(dev, b),
        VIDIOC_S_PARM => s_parm(dev, b).await,
        VIDIOC_UNSUBSCRIBE_EVENT => unsubscribe_event(b, events),
        VIDIOC_DQEVENT => dqevent(dev, b, ctx, events).await?,
        VIDIOC_G_PRIORITY => {
            wr_u32(b, 0, dev.lock().highest_priority());
            0
        }
        VIDIOC_S_PRIORITY => s_priority(dev, b, events),
        VIDIOC_CROPCAP => cropcap(dev, b),
        // `v4l_g_crop` asks for the crop rectangle, see `g_selection`.
        VIDIOC_G_CROP => errno(EINVAL),
        VIDIOC_G_SELECTION => g_selection(dev, b),
        VIDIOC_ENUMINPUT => enuminput(dev, b),
        VIDIOC_G_INPUT => g_input(dev, b).await,
        VIDIOC_S_INPUT => s_input(dev, b).await,
        _ => errno(ENOTTY),
    })
}

fn query_cap(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let (name, bus, is_meta, has_meta) = {
        let g = dev.lock();
        let is_meta = g.meta.is_some();
        (
            g.name.clone(),
            match g.camera.bus_info.as_str() {
                "" => alloc::format!("usb-narf-{}", g.index),
                known => known.into(),
            },
            is_meta,
            is_meta || g.meta_node.is_some(),
        )
    };
    wr_cstr(b, 0, 16, "uvcvideo"); // driver[16]
    wr_cstr(b, 16, 32, &name); // card[32]
    wr_cstr(b, 48, 32, &bus); // bus_info[32]
    wr_u32(b, 80, V4L2_VERSION); // version
    let common = V4L2_CAP_STREAMING | V4L2_CAP_EXT_PIX_FORMAT;
    // The capabilities are those of all nodes of the camera.
    let mut all = common | V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_DEVICE_CAPS;
    if has_meta {
        all |= V4L2_CAP_META_CAPTURE;
    }
    let own = match is_meta {
        true => V4L2_CAP_META_CAPTURE,
        false => V4L2_CAP_VIDEO_CAPTURE,
    };
    wr_u32(b, 84, all); // capabilities
    wr_u32(b, 88, common | own); // device_caps
    0
}

fn enum_fmt(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let index = rd_u32(b, 0) as usize;
    let g = dev.lock();
    let Some(fmt) = g.formats.get(index) else {
        return errno(EINVAL);
    };
    b[8..].fill(0);
    if fmt.compressed {
        wr_u32(b, 8, V4L2_FMT_FLAG_COMPRESSED); // flags
    }
    wr_cstr(b, 12, 32, &fmt.description); // description[32]
    wr_u32(b, 44, fmt.fourcc); // pixelformat
    0
}

/// Write the `v4l2_format` for `fmt`, whose frames have up to `sizeimage` bytes.
///
/// `fmt.pix` begins at **offset 8**, not 4: the `v4l2_format` union is
/// 8-byte aligned because `v4l2_window` (a union member) holds pointers, so
/// the `__u32 type` is followed by 4 bytes of padding.
fn write_pix_format(b: &mut [u8], formats: &[FmtEntry], fmt: &PixFormat, sizeimage: u32) {
    let entry = formats.iter().find(|f| f.fourcc == fmt.fourcc);
    let Colors(colorspace, xfer_func, ycbcr_enc) =
        entry.map_or(Colors::told(None), |entry| entry.colors);
    b.fill(0);
    wr_u32(b, 0, V4L2_BUF_TYPE_VIDEO_CAPTURE); // type
    wr_u32(b, 8, fmt.width); // pix.width
    wr_u32(b, 12, fmt.height); // pix.height
    wr_u32(b, 16, fmt.fourcc); // pix.pixelformat
    wr_u32(b, 20, V4L2_FIELD_NONE); // pix.field
    wr_u32(b, 24, fmt.bytesperline()); // pix.bytesperline
    wr_u32(b, 28, sizeimage); // pix.sizeimage
    wr_u32(b, 32, colorspace); // pix.colorspace
    wr_u32(b, 36, V4L2_PIX_FMT_PRIV_MAGIC); // pix.priv
    wr_u32(b, 44, ycbcr_enc); // pix.ycbcr_enc
    wr_u32(b, 52, xfer_func); // pix.xfer_func
}

fn g_fmt(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let g = dev.lock();
    write_pix_format(b, &g.formats, &g.format, g.control.max_video_frame_size);
    0
}

/// The most bytes a frame of `size` has, as far as the descriptors tell: for a
/// compressed format what the camera says there, if that is more than
/// [`PixFormat::sizeimage`].
fn frame_bytes(format: &FmtEntry, size: &FrameSize) -> u32 {
    let told = if format.compressed {
        size.max_frame_bytes
    } else {
        0
    };
    pix_format(format, size).sizeimage().max(told)
}

/// Ask the camera for `wish`. A node without one takes it as it is.
async fn probe_camera(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    mut wish: VsProbeCommit,
) -> Result<VsProbeCommit, i64> {
    let (ops, node, answer) = {
        let g = dev.lock();
        if g.camera.wants_frame_size {
            wish.max_video_frame_size = g.control.max_video_frame_size;
        }
        (g.stream_ops, g.index, agreed(&g.formats, wish))
    };
    let Some(ops) = ops else {
        return Ok(answer);
    };
    let answer = (ops.probe)(node, wish).await;
    answer.map_err(|e| if e > 0 { e } else { EIO })
}

/// `uvc_v4l2_try_format`: what the camera streams when it is asked for the
/// format closest to `(fourcc, width, height)`.
async fn try_format(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    (fourcc, width, height): (u32, u32, u32),
) -> Result<(PixFormat, VsProbeCommit), i64> {
    let asked = (width, height);
    let chosen = {
        let g = dev.lock();
        let at = g.formats.iter().position(|f| f.fourcc == fourcc);
        let at = at.or_else(|| {
            let default = g.default_format;
            g.formats.iter().position(|f| f.index == default)
        });
        let at = at.unwrap_or(0);
        let entry = g.formats.get(at).ok_or(EINVAL)?;
        // The size that shares the most area with the request, all in 16 bits a
        // side and 32 bits together.
        let (width, height) = (width & 0xffff, height & 0xffff);
        let size = entry.sizes.iter().min_by_key(|s| {
            let common = s.width.min(width) * s.height.min(height); // below 2^32
            let areas = s.width.wrapping_mul(s.height).wrapping_add(width * height);
            areas.wrapping_sub(common.wrapping_mul(2))
        });
        size.map(|size| {
            let interval = size.default_interval;
            let wish = wish(entry, size, interval);
            (at, pix_format(entry, size), wish, interval.max(1))
        })
    };
    let Some((at, mut format, wish, interval)) = chosen else {
        crate::uvc_dbg!(Format, "Unsupported size {}x{}", asked.0, asked.1);
        return Err(EINVAL);
    };
    crate::uvc_dbg!(
        Format,
        "Using default frame interval {}.{} us ({}.{} fps)",
        interval / 10,
        interval % 10,
        10_000_000 / interval,
        (100_000_000 / interval) % 10
    );
    let control = probe_camera(dev, wish).await?;
    // Some cameras answer a format or frame that they do not have. They are
    // taken to have accepted what they were asked for.
    let (is_format, is_frame) = {
        let g = dev.lock();
        let mut formats = g.formats.iter();
        let answered = formats.find(|f| f.index == control.format_index);
        let entry = answered.or(g.formats.get(at)).ok_or(EINVAL)?;
        let mut sizes = entry.sizes.iter();
        let size = sizes.find(|s| s.index == control.frame_index);
        format.fourcc = entry.fourcc;
        if let Some(size) = size {
            format = pix_format(entry, size);
        }
        (answered.is_some(), size.is_some())
    };
    if !is_format {
        crate::uvc_dbg!(
            Format,
            "Unknown bFormatIndex {}, using default",
            control.format_index
        );
    }
    if !is_frame {
        crate::uvc_dbg!(
            Format,
            "Unknown bFrameIndex {}, using default",
            control.frame_index
        );
    }
    Ok((format, control))
}

/// `uvc_ioctl_s_fmt`, and `uvc_ioctl_try_fmt` unless `commit`. The format stays
/// while there are buffers, which is looked at once the camera has answered.
async fn s_fmt(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8], commit: bool) -> u64 {
    let request = (rd_u32(b, 16), rd_u32(b, 8), rd_u32(b, 12));
    crate::uvc_dbg!(
        Format,
        "Trying format 0x{:08x} ({}): {}x{}",
        request.0,
        request.0.to_le_bytes().escape_ascii(),
        request.1,
        request.2
    );
    let (format, control) = match try_format(dev, request).await {
        Ok(answer) => answer,
        Err(e) => return errno(e),
    };
    let mut g = dev.lock();
    if commit {
        if !g.buffers.is_empty() {
            return errno(EBUSY);
        }
        g.format = format;
        g.control = control;
    }
    write_pix_format(b, &g.formats, &format, control.max_video_frame_size);
    0
}

fn enum_framesizes(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let index = rd_u32(b, 0) as usize;
    let pixfmt = rd_u32(b, 4);
    let g = dev.lock();
    let Some(entry) = g.formats.iter().find(|f| f.fourcc == pixfmt) else {
        return errno(EINVAL);
    };
    // Frames of one size that differ in their intervals count once.
    let mut last = None;
    let sizes = entry.sizes.iter().map(|s| (s.width, s.height));
    let mut sizes = sizes.filter(|&size| last.replace(size) != Some(size));
    let Some((width, height)) = sizes.nth(index) else {
        return errno(EINVAL);
    };
    b[8..].fill(0);
    wr_u32(b, 8, V4L2_FRMSIZE_TYPE_DISCRETE); // type
    wr_u32(b, 12, width); // discrete.width
    wr_u32(b, 16, height); // discrete.height
    0
}

fn enum_frameintervals(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let mut index = rd_u32(b, 0) as usize;
    let pixfmt = rd_u32(b, 4);
    let wanted = (rd_u32(b, 8), rd_u32(b, 12));
    b[16..].fill(0);
    let g = dev.lock();
    let Some(entry) = g.formats.iter().find(|f| f.fourcc == pixfmt) else {
        return errno(EINVAL);
    };
    // The intervals of every frame of this size, one after the other; a
    // continuous range is one entry.
    let sizes = entry.sizes.iter();
    for size in sizes.filter(|s| (s.width, s.height) == wanted) {
        let count = size.continuous.map_or(size.intervals.len(), |_| 1);
        if index >= count {
            index -= count;
            continue;
        }
        let write = |b: &mut [u8], at: usize, interval: u32| {
            let (numerator, denominator) = interval_to_fract(interval);
            wr_u32(b, at, numerator);
            wr_u32(b, at + 4, denominator);
        };
        if let Some((min, max, step)) = size.continuous {
            wr_u32(b, 16, V4L2_FRMIVAL_TYPE_STEPWISE); // type
            write(b, 20, min); // stepwise.min
            write(b, 28, max); // stepwise.max
            write(b, 36, step.max(1)); // stepwise.step
        } else {
            wr_u32(b, 16, V4L2_FRMIVAL_TYPE_DISCRETE); // type
            write(b, 20, size.intervals[index]); // discrete
        }
        return 0;
    }
    errno(EINVAL)
}

/// `__vb2_queue_alloc`: `count` buffers of `length` bytes, the first of them at
/// `first` in the queue, or as many as there is memory for.
async fn alloc_buffers(first: usize, count: usize, memory: u32, length: u32) -> Vec<V4l2Buffer> {
    let mut buffers = Vec::new();
    let mut cleared = 0;
    for index in first..first + count {
        let mut pool = None;
        if memory == V4L2_MEMORY_MMAP {
            pool = PoolFrames::alloc(length, &mut cleared).await;
            if pool.is_none() {
                break;
            }
        }
        let Some(buffer) = V4l2Buffer::new(index, memory, length, pool) else {
            break;
        };
        buffers.push(buffer);
    }
    buffers
}

/// `vb2_verify_memory_type`.
fn is_memory(memory: u32) -> bool {
    matches!(
        memory,
        V4L2_MEMORY_MMAP | V4L2_MEMORY_USERPTR | V4L2_MEMORY_DMABUF
    )
}

/// `vb2_ioctl_reqbufs`: replace the pool. Buffers that are still mapped or
/// exported keep their memory for as long as they are.
async fn reqbufs(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> u64 {
    let (mut count, memory) = (rd_u32(b, 0), rd_u32(b, 8));
    if !is_memory(memory) {
        return errno(EINVAL);
    }
    let (old, length) = {
        let mut g = dev.lock();
        if is_busy(&g, events) || g.streaming || g.waiting_in_dqbuf && count != 0 {
            return errno(EBUSY);
        }
        g.cancel_queue();
        if count == 0 {
            g.owner = None;
        }
        (
            core::mem::take(&mut g.buffers),
            g.control.max_video_frame_size,
        )
    };
    drop(old);
    if count != 0 {
        if length == 0 {
            return errno(EINVAL);
        }
        let buffers = alloc_buffers(0, MAX_BUFFERS.min(count as usize), memory, length).await;
        if buffers.is_empty() {
            return errno(ENOMEM);
        }
        count = buffers.len() as u32;
        // Nobody else set the queue or the format up meanwhile: the caller
        // has the queue lock.
        let mut g = dev.lock();
        g.owner = Some(Arc::downgrade(events));
        g.buffers = buffers;
    }
    wr_u32(b, 0, count); // count
    wr_u32(b, 12, BUF_CAPS); // capabilities
    wr_u32(b, 16, 0); // flags (__u8), reserved[3]
    0
}

/// `v4l_sanitize_format` for a `v4l2_pix_format`: the fields after `priv` count
/// only if that says so, and colours that there are not become the defaults.
fn sanitize_pix_format(pix: &mut [u8]) {
    const COLORSPACES: core::ops::RangeInclusive<u32> = 1..=12;
    const YCBCR_ENCS: core::ops::RangeInclusive<u32> = 1..=8;
    const QUANTIZATIONS: core::ops::RangeInclusive<u32> = 1..=2;
    const XFER_FUNCS: core::ops::RangeInclusive<u32> = 1..=7;
    if rd_u32(pix, 28) != V4L2_PIX_FMT_PRIV_MAGIC {
        wr_u32(pix, 28, V4L2_PIX_FMT_PRIV_MAGIC);
        pix[32..].fill(0);
    }
    if !COLORSPACES.contains(&rd_u32(pix, 24)) {
        wr_u32(pix, 24, 0);
        pix[36..48].fill(0);
    }
    let hsv = [
        fourcc(b'H', b'S', b'V', b'3'),
        fourcc(b'H', b'S', b'V', b'4'),
    ];
    let encodings = if hsv.contains(&rd_u32(pix, 8)) {
        128..=129
    } else {
        YCBCR_ENCS
    };
    // `ycbcr_enc`, `quantization` and `xfer_func`; the first two are looked at
    // as bytes.
    for (at, valid) in [(36, encodings), (40, QUANTIZATIONS), (44, XFER_FUNCS)] {
        let value = rd_u32(pix, at);
        let value = if at == 44 { value } else { value & 0xff };
        if !valid.contains(&value) {
            wr_u32(pix, at, 0);
        }
    }
}

/// `vb2_ioctl_create_bufs`: more buffers, of a size that the caller chooses.
async fn create_bufs(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> u64 {
    let (count, memory) = (rd_u32(b, 4) as usize, rd_u32(b, 8));
    let is_meta = dev.lock().meta.is_some();
    // format.fmt.meta.buffersize or format.fmt.pix.sizeimage
    let length = rd_u32(b, if is_meta { 28 } else { 44 });
    if !is_memory(memory) {
        return errno(EINVAL);
    }
    let first = dev.lock().buffers.len();
    let mut created = 0;
    if count != 0 {
        {
            let g = dev.lock();
            if is_busy(&g, events) {
                return errno(EBUSY);
            }
            if length == 0 {
                return errno(EINVAL);
            }
            if first >= MAX_BUFFERS {
                return errno(ENOBUFS);
            }
            match g.buffers.first() {
                None if g.waiting_in_dqbuf => return errno(EBUSY),
                Some(buf) if buf.memory != memory => return errno(EINVAL),
                _ => {}
            }
            // `uvc_queue_setup`: a frame has to fit.
            if length < g.control.max_video_frame_size {
                return errno(EINVAL);
            }
        }
        let count = count.min(MAX_BUFFERS - first);
        let mut buffers = alloc_buffers(first, count, memory, length).await;
        if buffers.is_empty() {
            return errno(ENOMEM);
        }
        created = buffers.len();
        // The caller has the queue lock, see `reqbufs`.
        let mut g = dev.lock();
        g.owner = Some(Arc::downgrade(events));
        g.buffers.append(&mut buffers);
    }
    wr_u32(b, 0, first as u32); // index
    wr_u32(b, 4, created as u32); // count
    if !is_meta {
        sanitize_pix_format(&mut b[24..24 + SZ_PIX_FORMAT]); // format.fmt.pix
    }
    b[224..].fill(0);
    wr_u32(b, 224, BUF_CAPS | V4L2_BUF_CAP_SUPPORTS_MAX_NUM_BUFFERS); // capabilities
    wr_u32(b, 232, MAX_BUFFERS as u32); // max_num_buffers
    0
}

/// `__fill_v4l2_buffer`: the `v4l2_buffer` that describes `buf` at `index`.
fn write_buffer_desc(b: &mut [u8], buf_type: u32, index: u32, buf: &V4l2Buffer) {
    b.fill(0);
    let mut flags = V4L2_BUF_FLAG_TIMESTAMP_MONOTONIC | V4L2_BUF_FLAG_TSTAMP_SRC_SOE;
    if buf.mapped() {
        flags |= V4L2_BUF_FLAG_MAPPED;
    }
    match buf.state {
        QState::Queued => flags |= V4L2_BUF_FLAG_QUEUED,
        QState::Done if buf.failed => flags |= V4L2_BUF_FLAG_DONE | V4L2_BUF_FLAG_ERROR,
        QState::Done => flags |= V4L2_BUF_FLAG_DONE,
        QState::Dequeued if buf.prepared => flags |= V4L2_BUF_FLAG_PREPARED,
        QState::Dequeued => {}
    }
    let us = buf.timestamp_ns / 1_000;
    wr_u32(b, 0, index); // index
    wr_u32(b, 4, buf_type); // type
    wr_u32(b, 8, buf.bytesused); // bytesused
    wr_u32(b, 12, flags); // flags
    wr_u32(b, 16, V4L2_FIELD_NONE); // field
    wr_u64(b, 24, us / 1_000_000); // timestamp.tv_sec
    wr_u64(b, 32, us % 1_000_000); // timestamp.tv_usec
    wr_u32(b, 56, buf.sequence); // sequence
    wr_u32(b, 60, buf.memory); // memory
    wr_u64(b, 64, buf.m); // m
    wr_u32(b, 72, buf.length); // length
}

fn querybuf(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let index = rd_u32(b, 0);
    let g = dev.lock();
    let Some(buf) = g.buffers.get(index as usize) else {
        return errno(EINVAL);
    };
    write_buffer_desc(b, g.buf_type(), index, buf);
    0
}

/// The memory that an application brings for a buffer.
#[derive(Default)]
struct Memory {
    m: u64,
    offset: usize,
    length: u32,
    frames: Vec<PhysFrame>,
    pins: Vec<UserPagePin>,
    import: Option<Import>,
}

/// What a buffer has already of the memory that an application brought, and its
/// length.
enum Held {
    Nothing,
    User(u64, u32),
    DmaBuf(TcbArc<dyn FileOps>, u32),
}

/// `__prepare_userptr` and `__prepare_dmabuf`: hold the memory that the
/// `v4l2_buffer` `b` names for a buffer of at least `min_length` bytes. `None`
/// if it is what the buffer has already.
async fn get_memory(
    b: &[u8],
    ctx: &dyn IoctlContext,
    min_length: u32,
    held: Held,
) -> Result<Option<Memory>, i64> {
    let mut length = rd_u32(b, 72);
    if rd_u32(b, 60) == V4L2_MEMORY_USERPTR {
        let address = rd_u64(b, 64);
        if matches!(held, Held::User(at, len) if (at, len) == (address, length)) {
            return Ok(None);
        }
        if length < min_length {
            return Err(EINVAL);
        }
        let offset = address as usize % PAGE;
        let pages = (offset + length as usize).div_ceil(PAGE) as u64;
        let pins = ctx.pin_user_pages(address - offset as u64, pages, true);
        let pins = pins.map_err(|e| match e {
            FsError::OutOfMemory => ENOMEM,
            _ => EFAULT,
        })?;
        let frames = pins.iter().map(|pin| PhysFrame::containing(pin.phys()));
        let frames = frame_list(frames).ok_or(ENOMEM)?;
        return Ok(Some(Memory {
            m: address,
            offset,
            length,
            frames,
            pins,
            import: None,
        }));
    }
    let fd = rd_i32(b, 64);
    let file = ctx.file(fd).map_err(|_| EINVAL)?;
    if !narf_filesystem::dma_buf::is_dma_buf_file(&*file) {
        return Err(EINVAL);
    }
    if length == 0 {
        length = file.stat().size.min(u64::from(u32::MAX)) as u32;
    }
    if length < min_length {
        return Err(EINVAL);
    }
    if let Held::DmaBuf(old, len) = &held {
        if core::ptr::addr_eq(TcbArc::as_ptr(old), TcbArc::as_ptr(&file)) && *len == length {
            return Ok(None);
        }
    }
    let import = import_dmabuf(file, length as usize).await;
    let (frames, import) = import.ok_or(EFAULT)?;
    Ok(Some(Memory {
        m: u64::from(fd as u32),
        offset: 0,
        length,
        frames,
        pins: Vec::new(),
        import: Some(import),
    }))
}

/// `vb2_queue_or_prepare_buf` and `__buf_prepare`: check the `v4l2_buffer` `b` of
/// a QBUF, or of a PREPARE_BUF if not `queue`, and get the memory of its buffer
/// ready. Answers the buffer's index. The caller has the queue lock.
async fn prepare(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &[u8],
    ctx: &dyn IoctlContext,
    queue: bool,
) -> Result<usize, i64> {
    let index = rd_u32(b, 0) as usize;
    let (kind, min_length, held) = {
        let mut g = dev.lock();
        let failed = g.queue_error;
        let buf = g.buffers.get_mut(index).ok_or(EINVAL)?;
        if rd_u32(b, 60) != buf.memory {
            return Err(EINVAL);
        }
        // uvcvideo takes no requests of a media device.
        if rd_u32(b, 12) & V4L2_BUF_FLAG_REQUEST_FD != 0 {
            return Err(if queue { EBADR } else { EINVAL });
        }
        // A failed queue takes no buffers until it is reset.
        if queue && failed {
            return Err(EIO);
        }
        if buf.state != QState::Dequeued || buf.prepared && !queue {
            return Err(EINVAL);
        }
        if failed {
            return Err(EIO);
        }
        if buf.prepared {
            return Ok(index);
        }
        (buf.bytesused, buf.sequence, buf.timestamp_ns) = (0, 0, 0);
        let held = match &buf.import {
            Some(import) => Held::DmaBuf(import._file.clone(), buf.length),
            None if !buf.pins.is_empty() => Held::User(buf.m, buf.length),
            None => Held::Nothing,
        };
        (buf.memory, buf.min_length, held)
    };
    let mut memory = None;
    if kind != V4L2_MEMORY_MMAP {
        memory = match get_memory(b, ctx, min_length, held).await {
            Ok(memory) => memory,
            Err(e) => {
                let mut g = dev.lock();
                let buf = g.buffers.get_mut(index).filter(|buf| !buf.prepared);
                let old = buf.map(V4l2Buffer::give_up_memory);
                drop(g);
                drop(old);
                return Err(e);
            }
        };
    }
    {
        let mut g = dev.lock();
        let buf = g.buffers.get_mut(index).ok_or(EINVAL)?;
        if let Some(new) = &mut memory {
            buf.m = new.m;
            buf.offset = new.offset;
            buf.length = new.length;
            core::mem::swap(&mut buf.frames, &mut new.frames);
            core::mem::swap(&mut buf.pins, &mut new.pins);
            core::mem::swap(&mut buf.import, &mut new.import);
        } else if kind == V4L2_MEMORY_DMABUF {
            // The same dma-buf may have another descriptor now.
            buf.m = u64::from(rd_u32(b, 64));
        }
        buf.prepared = true;
    }
    // What the buffer had goes without the lock, see `Import`.
    drop(memory);
    Ok(index)
}

/// `vb2_ioctl_prepare_buf`: get a buffer's memory ready before it is queued.
async fn prepare_buf(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
) -> u64 {
    match prepare(dev, b, ctx, false).await {
        Ok(_) => querybuf(dev, b),
        Err(e) => errno(e),
    }
}

/// `vb2_ioctl_qbuf`: hand a buffer to the driver.
async fn qbuf(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
) -> u64 {
    let index = match prepare(dev, b, ctx, true).await {
        Ok(index) => index,
        Err(e) => return errno(e),
    };
    {
        let mut g = dev.lock();
        g.waiting_for_buffers = false;
        g.turns += 1;
        let turn = g.turns;
        if let Some(buf) = g.buffers.get_mut(index) {
            buf.state = QState::Queued;
            buf.turn = turn;
        }
    }
    querybuf(dev, b)
}

/// The buffer in `state` that was queued first.
fn first_in(g: &VideoDevice, state: QState) -> Option<usize> {
    let buffers = g.buffers.iter().enumerate();
    let buffers = buffers.filter(|(_, buf)| buf.state == state);
    buffers.min_by_key(|(_, buf)| buf.turn).map(|(i, _)| i)
}

/// Fill the first queued buffer with `data`, the frame with number `sequence`,
/// which was captured at `ts_ns`, and mark it `Done`. Returns whether it is
/// damaged, by what the driver says or as it is too long, and `None` if no
/// buffer is queued.
pub(crate) fn fill_queued_buffer(
    dev: &mut VideoDevice,
    data: &[u8],
    ts_ns: u64,
    sequence: u32,
    damaged: bool,
) -> Option<bool> {
    let idx = first_in(dev, QState::Queued)?;
    let buf = &mut dev.buffers[idx];
    let used = buf.fill(data);
    // As in Linux a frame that is too long for its buffer is damaged.
    buf.failed = damaged || used.is_none_or(|used| (used as usize) < data.len());
    buf.bytesused = used.unwrap_or(0);
    buf.sequence = sequence;
    buf.timestamp_ns = ts_ns;
    buf.state = QState::Done;
    Some(buf.failed)
}

#[doc(hidden)]
/// Test-only: have `dev` stream into one queued buffer of a page.
pub fn __stream_for_test(dev: &mut VideoDevice) {
    let mut pool = PoolFrames(Vec::new());
    if !pool.grow(1) {
        return;
    }
    let buffer = V4l2Buffer::new(0, V4L2_MEMORY_MMAP, PAGE as u32, Some(pool));
    dev.buffers = buffer.into_iter().collect();
    dev.buffers[0].state = QState::Queued;
    dev.streaming = true;
}

#[doc(hidden)]
/// Test-only: the frame in the buffer of [`__stream_for_test`], which is then
/// queued again. `None` before there is one.
pub fn __take_frame_for_test(dev: &mut VideoDevice) -> Option<Vec<u8>> {
    let index = first_in(dev, QState::Done)?;
    let buf = &mut dev.buffers[index];
    let mut data = vec![0u8; buf.bytesused as usize];
    let page = buf.frames.first()?.start_address().kernel_ptr::<u8>();
    // SAFETY: the buffer is one page of RAM that it owns, and `fill` holds
    // `bytesused` to its length.
    unsafe { core::ptr::copy_nonoverlapping(page, data.as_mut_ptr(), data.len()) };
    buf.state = QState::Queued;
    Some(data)
}

/// The one request that waits for a frame, for as long as this lives
/// (`vb2_queue::waiting_in_dqbuf`).
struct FrameWait<'d> {
    dev: &'d Arc<IrqSafeSpinLock<VideoDevice>>,
    readiness: Arc<Readiness>,
}

impl FrameWait<'_> {
    fn id(&self) -> u64 {
        Arc::as_ptr(self.dev) as usize as u64
    }

    /// Wait until there is a frame, or none will come.
    async fn over(&self) {
        core::future::poll_fn(|cx| {
            // The waker is there before the look, so no change gets past it.
            let interest = POLL_IN | POLL_ERR;
            let ready = self.readiness.arm(self.id(), interest, cx.waker());
            {
                let g = self.dev.lock();
                if !g.streaming || g.queue_error || first_in(&g, QState::Done).is_some() {
                    return Poll::Ready(());
                }
            }
            if ready.is_ready() {
                // It was not left there, for a frame that is gone by now.
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        })
        .await
    }
}

impl Drop for FrameWait<'_> {
    fn drop(&mut self) {
        self.readiness.disarm(self.id());
        self.dev.lock().waiting_in_dqbuf = false;
    }
}

/// `vb2_core_dqbuf`: take the buffer that was filled first, and wait for one if
/// the file is not `O_NONBLOCK`.
async fn dqbuf(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
) -> Result<u64, FsError> {
    let mut wait = None;
    loop {
        let over = {
            let mut g = dev.lock();
            if g.waiting_in_dqbuf && wait.is_none() {
                return Ok(errno(EBUSY));
            }
            if !g.streaming {
                return Ok(errno(EINVAL));
            }
            // The stream died.
            if g.queue_error {
                return Ok(errno(EIO));
            }
            if let Some(index) = first_in(&g, QState::Done) {
                let buf_type = g.buf_type();
                let buf = &mut g.buffers[index];
                write_buffer_desc(b, buf_type, index as u32, buf);
                wr_u32(b, 12, rd_u32(b, 12) & !V4L2_BUF_FLAG_DONE);
                buf.state = QState::Dequeued;
                buf.prepared = false;
                g.refresh_readiness();
                return Ok(0);
            }
            if ctx.nonblocking() {
                return Ok(errno(EAGAIN));
            }
            g.waiting_in_dqbuf = true;
            let readiness = g.readiness.clone();
            wait.get_or_insert_with(|| FrameWait { dev, readiness })
                .over()
        };
        if interruptible(over).await.is_none() {
            return Err(FsError::Restart);
        }
    }
}

async fn streamon(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8], on: bool) -> u64 {
    // arg points to an `int` buf-type.
    if rd_u32(b, 0) != dev.lock().buf_type() {
        return errno(EINVAL);
    }
    if on {
        // Snapshot the streaming hooks and what the camera answered under
        // the lock; the device lock is never held across the hardware
        // call (the capture pump takes it to deliver frames).
        let (ops, node, mut control) = {
            let mut g = dev.lock();
            if g.streaming {
                // Already streaming: STREAMON is a no-op success and
                // must not re-run the hardware negotiation.
                return 0;
            }
            if g.buffers.is_empty() {
                return errno(EINVAL);
            }
            g.sequence = 0;
            (g.stream_ops, g.index, g.control)
        };
        if let Some(ops) = ops {
            // Nobody has asked the camera yet, so there is no answer of its
            // that it could be committed to.
            if control.max_payload_transfer_size == 0 {
                control = match probe_camera(dev, control).await {
                    Ok(answer) => answer,
                    Err(e) => return errno(e),
                };
                dev.lock().control = control;
            }
            // The hardware composition runs first; only a successful
            // negotiation marks the device streaming. A failure fails
            // the ioctl — a stream that never started must not look
            // like one that is merely slow (no black streams).
            if let Err(e) = (ops.start)(node, control).await {
                return errno(if e > 0 { e } else { EIO });
            }
        }
        restore_controls(dev).await;
        let mut g = dev.lock();
        if g.disconnected {
            // Unplugged meanwhile: nothing would end the stream any more.
            return errno(ENODEV);
        }
        g.streaming = true;
        return 0;
    }
    // STREAMOFF: reverse the composition first (stop the capture pump,
    // release the streaming alternate setting), then reset local state.
    // The hook's result is ignored — local teardown always completes, also
    // where nothing streams.
    let (ops, node) = {
        let mut g = dev.lock();
        let ops = g.stream_ops.filter(|_| g.streaming);
        if g.streaming {
            g.stats.stop(narf_time::monotonic_ns());
        }
        g.streaming = false;
        (ops, g.index)
    };
    if let Some(ops) = ops {
        let _ = (ops.stop)(node).await;
    }
    dev.lock().cancel_queue();
    0
}

/// `uvc_v4l2_get_streamparm`.
fn g_parm(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    b[4..].fill(0);
    write_time_per_frame(b, dev.lock().control.frame_interval);
    0
}

/// `uvc_v4l2_set_streamparm`: ask the camera for the interval closest to the
/// request that a frame of the current size has, and report its answer.
async fn s_parm(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    // capture.timeperframe sits at offset 12 (capability, capturemode).
    let wanted = fraction_to_interval(rd_u32(b, 12), rd_u32(b, 16));
    crate::uvc_dbg!(
        Format,
        "Setting frame interval to {}/{} ({wanted})",
        rd_u32(b, 12),
        rd_u32(b, 16)
    );
    let wish = {
        let g = dev.lock();
        if g.streaming {
            return errno(EBUSY);
        }
        let mut wish = g.control;
        let current = (g.format.width, g.format.height);
        let sizes = g.formats.iter().filter(|f| f.fourcc == g.format.fourcc);
        let sizes = sizes.take(1).flat_map(|f| &f.sizes);
        let frames = sizes.filter(|s| (s.width, s.height) == current);
        let frames = frames.map(|s| (s.index, nearest_frame_interval(s, wanted)));
        let best = frames.min_by_key(|&(index, interval)| {
            (interval.abs_diff(wanted), index != wish.frame_index)
        });
        if let Some((index, interval)) = best {
            wish.frame_index = index;
            wish.frame_interval = interval;
        }
        wish
    };
    let control = match probe_camera(dev, wish).await {
        Ok(control) => control,
        Err(e) => return errno(e),
    };
    dev.lock().control = control;
    // `v4l_s_parm`
    wr_u32(b, 8, rd_u32(b, 8) & V4L2_MODE_HIGHQUALITY); // capture.capturemode
    wr_u32(b, 20, 0); // capture.extendedmode
    b[28..44].fill(0); // capture.reserved
    write_time_per_frame(b, control.frame_interval);
    0
}

/// Write `capability` and `timeperframe` of a `v4l2_captureparm`, which begins
/// at offset 4.
fn write_time_per_frame(b: &mut [u8], interval: u32) {
    let (numerator, denominator) = interval_to_fract(interval);
    wr_u32(b, 4, V4L2_CAP_TIMEPERFRAME); // capability
    wr_u32(b, 12, numerator); // timeperframe.numerator
    wr_u32(b, 16, denominator); // timeperframe.denominator
}

/// `V4L2_CTRL_ID2WHICH`: the class of a control.
const fn class_of(id: u32) -> u32 {
    id & 0x0fff_0000
}

/// `uvc_control_classes`: the headings that a list of controls has.
const CLASSES: [(u32, &str); 2] = [
    (0x0098_0001, "User Controls"),
    (0x009a_0001, "Camera Controls"),
];

/// Which of the standard's controls `control` is.
fn standard_of(control: &ControlState) -> Option<ControlId> {
    match control.place {
        Some(place) => place.control,
        None => ControlId::from_v4l2_id(control.id),
    }
}

/// The control that decides whether `control` does anything, and the value it has to
/// have for that (`uvc_control_mapping::master_id`).
fn master_of(control: &ControlState) -> Option<(u32, i32)> {
    /// `V4L2_EXPOSURE_MANUAL`.
    const MANUAL: i32 = 1;
    let (master, manual) = match standard_of(control)? {
        ControlId::Hue => (ControlId::HueAuto, 0),
        ControlId::WhiteBalanceTemperature | ControlId::BlueBalance | ControlId::RedBalance => {
            (ControlId::WhiteBalanceAuto, 0)
        }
        ControlId::ExposureTimeAbsolute => (ControlId::AeMode, MANUAL),
        ControlId::Focus => (ControlId::AutoFocus, 0),
        _ => return None,
    };
    Some((master.v4l2_id(), manual))
}

/// The controls that `master` decides about (`uvc_control_mapping::slave_ids`).
fn slaves_of(master: &ControlState) -> &'static [ControlId] {
    match standard_of(master) {
        Some(ControlId::HueAuto) => &[ControlId::Hue],
        Some(ControlId::AeMode) => &[ControlId::ExposureTimeAbsolute],
        Some(ControlId::WhiteBalanceAuto) => &[ControlId::WhiteBalanceTemperature],
        Some(ControlId::WhiteBalanceComponentAuto) => {
            &[ControlId::BlueBalance, ControlId::RedBalance]
        }
        Some(ControlId::AutoFocus) => &[ControlId::Focus],
        _ => &[],
    }
}

/// `__uvc_find_control`: the control with `id` in the unit that has `other`.
fn beside(controls: &[ControlState], other: &ControlState, id: u32) -> Option<ControlState> {
    let unit = other.place.map(|place| place.unit);
    let mut there = controls
        .iter()
        .filter(|c| c.place.map(|place| place.unit) == unit);
    there.find(|c| c.id == id).copied()
}

/// The headings of the classes that `controls` are of (`__uvc_query_v4l2_class`).
fn headings(controls: &[ControlState]) -> impl Iterator<Item = ControlState> + '_ {
    let present = move |heading: u32| {
        let mut classes = controls.iter().map(|c| class_of(c.id));
        classes.any(|class| class == class_of(heading))
    };
    let headings = CLASSES.into_iter().filter(move |(id, _)| present(*id));
    headings.map(|(id, name)| ControlState {
        ctrl_type: V4L2_CTRL_TYPE_CTRL_CLASS,
        flags: V4L2_CTRL_FLAG_READ_ONLY | V4L2_CTRL_FLAG_WRITE_ONLY,
        ..ControlState::integer(id, name, 0, 0, 0, 0, 0)
    })
}

/// The heading or the control with `id`.
fn listed(controls: &[ControlState], id: u32) -> Option<ControlState> {
    let heading = headings(controls).find(|c| c.id == id);
    heading.or_else(|| controls.iter().find(|c| c.id == id).copied())
}

/// `uvc_ctrl_populate_cache`: `control` with its limits, for which the camera is asked if
/// it has not told them yet.
async fn limited(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    control: &ControlState,
) -> Result<ControlState, i64> {
    let field = dev.lock().field_of(control);
    match field {
        Some(field) => field.limited(dev, *control).await,
        None => Ok(*control),
    }
}

/// `__uvc_queryctrl_boundaries`: [`limited`]. If something went wrong on the way, the
/// camera is asked once more (`MAX_QUERY_RETRIES`).
async fn boundaries(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    control: &ControlState,
) -> Result<ControlState, i64> {
    match limited(dev, control).await {
        Err(EIO) => limited(dev, control).await,
        told => told,
    }
}

/// `__uvc_query_v4l2_ctrl`: `control` as an application sees it, with its limits, and
/// marked where another one of its unit has it. One whose limits the camera did not tell
/// is marked from then on, and has none until it tells them.
async fn queried(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    mut control: ControlState,
) -> Result<ControlState, i64> {
    let master = master_of(&control).and_then(|(master, manual)| {
        let found = beside(&dev.lock().controls, &control, master)?;
        Some((found, manual))
    });
    let master = master.filter(|(master, _)| master.flags & V4L2_CTRL_FLAG_WRITE_ONLY == 0);
    if let Some((master, manual)) = master {
        let mut value = current_value(dev, &master).await;
        if value == Err(EIO) {
            value = current_value(dev, &master).await;
        }
        match value {
            Ok(value) if value != manual => control.flags |= V4L2_CTRL_FLAG_INACTIVE,
            // A camera that does not tell has it unmarked.
            Ok(_) | Err(EIO) => {}
            Err(e) => return Err(e),
        }
    }
    if control.ctrl_type == V4L2_CTRL_TYPE_RECT {
        return Ok(control);
    }
    if let Ok(limited) = boundaries(dev, &control).await {
        return Ok(limited);
    }
    let same = |own: &&mut ControlState| (own.id, own.place) == (control.id, control.place);
    if let Some(own) = dev.lock().controls.iter_mut().find(same) {
        own.flags |= V4L2_CTRL_FLAG_DISABLED;
    }
    control.flags |= V4L2_CTRL_FLAG_DISABLED;
    (control.min, control.max, control.step, control.default) = (0, 0, 0, 0);
    Ok(control)
}

/// `uvc_ctrl_clamp`: the value that `control` gets for `value`. The camera is asked for
/// the limits if they decide about that and it has not told them yet, and without an
/// answer the error is its.
async fn clamped(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    control: &ControlState,
    value: i32,
) -> Result<i32, i64> {
    let mapping = dev.lock().mapping_of(control);
    let clamp = |control: &ControlState| match &mapping {
        Some(mapping) => mapping.clamp(control, value),
        None => control.validate(value),
    };
    let by_camera = match control.ctrl_type {
        V4L2_CTRL_TYPE_INTEGER | V4L2_CTRL_TYPE_BITMASK => true,
        V4L2_CTRL_TYPE_MENU => {
            // What is no item of the menu needs no answer of the camera.
            clamp(control)?;
            tells_items(control, mapping.as_deref())
        }
        _ => false,
    };
    if by_camera {
        clamp(&limited(dev, control).await?)
    } else {
        clamp(control)
    }
}

/// Whether the camera says which items of the menu `control` it has
/// (`UVC_CTRL_DATA_TYPE_BITMASK`).
fn tells_items(control: &ControlState, mapping: Option<&Mapping>) -> bool {
    match mapping {
        Some(mapping) => mapping.tells_items(),
        None => standard_of(control) == Some(ControlId::AeMode),
    }
}

/// What a control request does with the controls it names.
#[derive(Copy, Clone, PartialEq, Eq)]
enum ExtCtrlOp {
    Get,
    Set,
    Try,
}

/// Whether `control` has no GET_DEF in UVC (`uvc_ctrls`).
fn has_no_default(control: &ControlState) -> bool {
    use ControlId::{AePriority, IrisRelative, Privacy};
    matches!(
        standard_of(control),
        Some(AePriority | IrisRelative | Privacy)
    )
}

/// `uvc_ctrl_is_accessible`: whether a request may do `op` to the control at
/// `at` of `wanted`, the ids and values that it names. `Ok(true)` says that it
/// can be read for `which`.
async fn accessible(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    op: ExtCtrlOp,
    which: u32,
    wanted: &[(u32, i32)],
    at: usize,
) -> Result<bool, i64> {
    let limits = matches!(which, V4L2_CTRL_WHICH_MIN_VAL | V4L2_CTRL_WHICH_MAX_VAL);
    let control = listed(&dev.lock().controls, wanted[at].0).ok_or(EINVAL)?;
    if control.ctrl_type == V4L2_CTRL_TYPE_CTRL_CLASS {
        return Err(if limits { EINVAL } else { EACCES });
    }
    if limits && control.flags & V4L2_CTRL_FLAG_HAS_WHICH_MIN_MAX == 0 {
        return Err(EINVAL);
    }
    if op == ExtCtrlOp::Get {
        // `uvc_ctrl_is_readable`.
        return Ok(match which {
            V4L2_CTRL_WHICH_CUR_VAL => control.flags & V4L2_CTRL_FLAG_WRITE_ONLY == 0,
            V4L2_CTRL_WHICH_DEF_VAL => !has_no_default(&control),
            V4L2_CTRL_WHICH_MIN_VAL | V4L2_CTRL_WHICH_MAX_VAL => true,
            _ => !matches!(
                control.ctrl_type,
                V4L2_CTRL_TYPE_INTEGER | V4L2_CTRL_TYPE_RECT
            ),
        });
    }
    if control.flags & V4L2_CTRL_FLAG_READ_ONLY != 0 {
        return Err(EACCES);
    }
    if op != ExtCtrlOp::Set {
        return Ok(false);
    }
    let Some((master, manual)) = master_of(&control) else {
        return Ok(false);
    };
    // The request may hand the control over itself.
    let handed = wanted.iter().rev().find(|(id, _)| *id == master);
    let value = match handed {
        Some((_, value)) => *value,
        None => {
            let master = beside(&dev.lock().controls, &control, master);
            match master.filter(|c| c.flags & V4L2_CTRL_FLAG_WRITE_ONLY == 0) {
                // Without an answer of the camera it is let through.
                Some(master) => current_value(dev, &master).await.unwrap_or(manual),
                None => manual,
            }
        }
    };
    if value == manual {
        Ok(false)
    } else {
        Err(EACCES)
    }
}

/// `__uvc_ctrl_get`: the value that the camera has for `control`, and where there is
/// no camera behind the node the one it was set to. A failed transfer fails the
/// request and leaves what is known of the control alone.
async fn current_value(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    control: &ControlState,
) -> Result<i32, i64> {
    if control.ctrl_type == V4L2_CTRL_TYPE_RECT {
        return Ok(0);
    }
    let field = dev.lock().field_of(control);
    let value = match field.filter(|field| field.has_camera()) {
        Some(field) => field.get(dev).await?,
        None => return Ok(control.value),
    };
    note_value(&mut dev.lock(), control, value);
    Ok(value)
}

/// Control `control` is `value` now.
fn note_value(dev: &mut VideoDevice, control: &ControlState, value: i32) {
    let mut controls = dev.controls.iter_mut();
    if let Some(own) = controls.find(|c| (c.id, c.place) == (control.id, control.place)) {
        own.value = value;
    }
}

/// Where a program has the values of a request's controls that are more than a number
/// (`v4l2_ext_control::ptr`).
struct Payloads<'a> {
    ctx: &'a dyn IoctlContext,
    /// For each control the size that the program says, and the address.
    places: Vec<(u32, u64)>,
}

/// `sizeof(struct v4l2_rect)`
const SZ_RECT: usize = 16;

impl Payloads<'_> {
    /// `uvc_mapping_get_xctrl_compound`: give the program the rectangle that `which` asks
    /// of `field`, for the control at `at` of the request.
    async fn give(
        &mut self,
        dev: &IrqSafeSpinLock<VideoDevice>,
        which: u32,
        field: &unit_controls::Field,
        at: usize,
    ) -> Result<(), i64> {
        let (size, address) = self.places[at];
        if size < SZ_RECT as u32 {
            self.places[at].0 = SZ_RECT as u32;
            return Err(ENOSPC);
        }
        let data = match which {
            V4L2_CTRL_WHICH_DEF_VAL => field.limit(dev, extension_unit::GET_DEF).await?,
            V4L2_CTRL_WHICH_MIN_VAL => field.limit(dev, extension_unit::GET_MIN).await?,
            V4L2_CTRL_WHICH_MAX_VAL => field.limit(dev, extension_unit::GET_MAX).await?,
            _ => field.load(dev).await?,
        };
        let rect = crate::uvc::control::region(&data).ok_or(EIO)?;
        let mut raw = [0u8; SZ_RECT];
        for (at, number) in rect.into_iter().enumerate() {
            wr_i32(&mut raw, at * 4, number);
        }
        self.ctx.write(address, &raw).map_err(|_| EFAULT)
    }

    /// `uvc_mapping_set_xctrl_compound`: put the rectangle of the control at `at` of the
    /// request into `data`, the UVC control.
    fn take(&self, at: usize, data: &mut [u8]) -> Result<(), i64> {
        let (size, address) = self.places[at];
        if size != SZ_RECT as u32 {
            return Err(EINVAL);
        }
        let mut raw = [0u8; SZ_RECT];
        self.ctx.read(address, &mut raw).map_err(|_| EFAULT)?;
        let rect = [0, 4, 8, 12].map(|at| rd_i32(&raw, at));
        let region = data.get_mut(..8).ok_or(EIO)?;
        crate::uvc::control::set_region(rect, region);
        Ok(())
    }
}

/// `uvc_ctrl_get`: what `which` asks of control `id`.
async fn read_control(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    which: u32,
    id: u32,
) -> Result<i32, i64> {
    let control = listed(&dev.lock().controls, id).ok_or(EINVAL)?;
    if control.ctrl_type == V4L2_CTRL_TYPE_CTRL_CLASS {
        return Err(EACCES);
    }
    match which {
        V4L2_CTRL_WHICH_DEF_VAL => Ok(boundaries(dev, &control).await?.default),
        V4L2_CTRL_WHICH_MIN_VAL => Ok(boundaries(dev, &control).await?.min),
        V4L2_CTRL_WHICH_MAX_VAL => Ok(boundaries(dev, &control).await?.max),
        _ => current_value(dev, &control).await,
    }
}

/// `uvc_ioctl_g_ext_ctrls` and `uvc_ioctl_s_try_ext_ctrls`: read or change the
/// controls `wanted`, each an id and a value, and say what they are then. The
/// error comes with the `error_idx` of the request.
///
/// No value is sent to the camera before all of the request is found good. What is
/// remembered of a control is what the camera took. One request has all controls of the
/// camera to itself, and a signal ends the wait for that.
async fn access_controls(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    op: ExtCtrlOp,
    which: u32,
    wanted: &mut [(u32, i32)],
    payloads: &mut Payloads<'_>,
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> Result<(), (i64, u32)> {
    let count = wanted.len() as u32;
    let index = |at: usize| match op {
        ExtCtrlOp::Try => at as u32,
        _ => count,
    };
    let turn = dev.lock().control_lock.clone();
    let turn = interruptible(turn.lock()).await;
    let _turn = turn.ok_or((ERESTARTSYS, count))?;
    for at in 0..wanted.len() {
        let readable = accessible(dev, op, which, wanted, at).await;
        // `uvc_ctrl_check_access` looks no further than the first control that
        // can be read.
        if readable.map_err(|e| (e, index(at)))? {
            break;
        }
    }
    if op == ExtCtrlOp::Set {
        let changes = match set_controls(dev, wanted, payloads).await {
            Ok(changes) => changes,
            Err((e, at)) => {
                dev.lock().request_is_over(|_| true);
                return Err((e, index(at)));
            }
        };
        let committed = commit_controls(dev, changes, wanted, events).await;
        return committed.map_err(|(e, at)| (e, at as u32));
    }
    let done = match op {
        ExtCtrlOp::Get => read_controls(dev, which, wanted, payloads).await,
        _ => set_controls(dev, wanted, payloads).await.map(|_| ()),
    };
    dev.lock().request_is_over(|_| true);
    done.map_err(|(e, at)| (e, at as u32))
}

/// Read the controls `wanted`. The error comes with the place of the one that it is for.
async fn read_controls(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    which: u32,
    wanted: &mut [(u32, i32)],
    payloads: &mut Payloads<'_>,
) -> Result<(), (i64, usize)> {
    for (at, (id, value)) in wanted.iter_mut().enumerate() {
        let region = {
            let g = dev.lock();
            let control = g.control_with(*id);
            let control = control.filter(|c| c.ctrl_type == V4L2_CTRL_TYPE_RECT);
            control.and_then(|control| g.field_of(&control))
        };
        if let Some(field) = region {
            let given = payloads.give(dev, which, &field, at).await;
            given.map_err(|e| (e, at))?;
            continue;
        }
        let read = read_control(dev, which, *id).await;
        *value = read.map_err(|e| (e, at))?;
    }
    Ok(())
}

/// [`set_control`] for all of `wanted`.
async fn set_controls(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    wanted: &mut [(u32, i32)],
    payloads: &Payloads<'_>,
) -> Result<Changes, (i64, usize)> {
    let mut changes = Changes::default();
    for (at, (id, value)) in wanted.iter_mut().enumerate() {
        let set = set_control(dev, &mut changes, (at, *id), value, payloads).await;
        set.map_err(|e| (e, at))?;
    }
    Ok(changes)
}

/// `uvc_ctrl_set`: the request has control `id`, at `at` in it, be `value`, which
/// becomes the value that the control can have, or what `payloads` has for it. Nothing is
/// sent yet.
async fn set_control(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    changes: &mut Changes,
    (at, id): (usize, u32),
    value: &mut i32,
    payloads: &Payloads<'_>,
) -> Result<(), i64> {
    let (control, field) = {
        let g = dev.lock();
        let control = g.control_with(id).ok_or(EINVAL)?;
        (control, g.field_of(&control))
    };
    *value = clamped(dev, &control, *value).await?;
    let field = field.filter(|field| field.has_camera());
    let data = changes.data_of(dev, field.as_ref(), (at, id)).await?;
    let Some(field) = field else {
        return Ok(());
    };
    if control.ctrl_type == V4L2_CTRL_TYPE_RECT {
        payloads.take(at, data)?;
    } else {
        field.put(*value, data);
    }
    field.note_modified(dev);
    Ok(())
}

/// `__uvc_ctrl_commit`: send what `changes` has, in the order of the units, until the
/// camera refuses one. Files hear of the controls of each unit that took all that is for
/// it. The error comes with the place in the request of the first control that was sent
/// with the one that it is for.
async fn commit_controls(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    changes: Changes,
    wanted: &[(u32, i32)],
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> Result<(), (i64, usize)> {
    let units: Vec<Vec<Dirty>> = changes.by_unit(&dev.lock());
    let mut committed = Ok(());
    // The units that files have heard of. What they were asked for that stays known.
    let mut told = Vec::new();
    for unit in units {
        let id = unit[0].unit();
        match commit_unit(dev, &unit, wanted, events).await {
            Ok(taken) => {
                dev.lock().request_is_over(|other| Some(other) == id);
                send_ctrl_events(dev, &taken, wanted, events).await;
                told.push(id);
            }
            Err(failed) => {
                committed = Err(failed);
                break;
            }
        }
    }
    dev.lock()
        .request_is_over(|other| !told.contains(&Some(other)));
    committed
}

/// `uvc_ctrl_commit_entity`: send the changes of one unit, and say which controls it
/// took.
async fn commit_unit(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    unit: &[Dirty],
    wanted: &[(u32, i32)],
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> Result<Vec<u32>, (i64, usize)> {
    let mut taken = Vec::new();
    for dirty in unit {
        dirty.send(dev).await.map_err(|e| (e, dirty.first))?;
        remember(dev, &dirty.ids, wanted);
        note_setter(dev, &dirty.ids, events);
        taken.extend_from_slice(&dirty.ids);
    }
    Ok(taken)
}

/// The camera took the controls `taken`, with the values of `wanted`.
fn remember(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, taken: &[u32], wanted: &[(u32, i32)]) {
    let mut g = dev.lock();
    for id in taken {
        // The last value for a control is the one that was sent. That of a compound one
        // is where a program has it.
        let sent = wanted.iter().rev().find(|(other, _)| other == id);
        let control = g.control_with(*id);
        let control = control.filter(|c| c.ctrl_type != V4L2_CTRL_TYPE_RECT);
        if let (Some(control), Some((_, value))) = (control, sent) {
            note_value(&mut g, &control, *value);
        }
    }
}

/// `uvc_ctrl_restore_values`: a camera that forgets its controls when it starts to
/// stream has those set again that programs set or tried, of all its chains and in the
/// order of its units. If it refuses one, the rest is left, and it streams nevertheless.
async fn restore_controls(dev: &Arc<IrqSafeSpinLock<VideoDevice>>) {
    let forgets = dev.lock().camera.forgets_controls;
    if forgets {
        set_controls_again(dev).await;
    }
}

/// `uvc_ctrl_restore_values` for the camera of `dev`, which forgot its controls.
pub(crate) async fn set_controls_again(dev: &Arc<IrqSafeSpinLock<VideoDevice>>) {
    let (units, chains) = {
        let g = dev.lock();
        (g.camera.entities.clone(), g.chains.clone())
    };
    let chains: Vec<Arc<IrqSafeSpinLock<VideoDevice>>> =
        chains.lock().iter().filter_map(Weak::upgrade).collect();
    for unit in units {
        // A unit is in one chain at most.
        let mut chains = chains.iter();
        let chain = chains.find(|chain| chain.lock().camera.units.contains(&unit));
        let Some(chain) = chain else {
            continue;
        };
        if !unit_controls::restore_unit(chain, unit).await {
            return;
        }
    }
}

/// `VIDIOC_G_CTRL` and `VIDIOC_S_CTRL`: a request for one control.
async fn one_ctrl(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
    op: ExtCtrlOp,
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> u64 {
    let mut wanted = [(rd_u32(b, 0), rd_i32(b, 4))];
    // There is no room for more than a number.
    let mut payloads = Payloads {
        ctx,
        places: vec![(0, 0)],
    };
    let which = V4L2_CTRL_WHICH_CUR_VAL;
    let done = access_controls(dev, op, which, &mut wanted, &mut payloads, events);
    match done.await {
        Ok(()) => {
            wr_i32(b, 4, wanted[0].1);
            0
        }
        Err((e, _)) => errno(e),
    }
}

/// `uvc_ctrl_send_events`: the file `from` had the camera set the controls
/// `taken`, by the request `wanted`. A control that the camera sets in its own
/// time is not told of until then.
async fn send_ctrl_events(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    taken: &[u32],
    wanted: &[(u32, i32)],
    from: &Arc<IrqSafeSpinLock<FdEvents>>,
) {
    let named = |id: u32| wanted.iter().any(|(other, _)| *other == id);
    // In the order of the request.
    for &(id, value) in wanted.iter().filter(|(id, _)| taken.contains(id)) {
        let control = dev.lock().control_with(id);
        let Some(control) = control.filter(|c| c.info & INFO_ASYNCHRONOUS == 0) else {
            continue;
        };
        for slave in slaves_of(&control) {
            if !named(slave.v4l2_id()) {
                send_slave_event(dev, &control, *slave, Some(from)).await;
            }
        }
        let mut changes = V4L2_EVENT_CTRL_CH_VALUE;
        if master_of(&control).is_some_and(|(master, _)| named(master)) {
            changes |= V4L2_EVENT_CTRL_CH_FLAGS;
        }
        let value = match control.ctrl_type {
            V4L2_CTRL_TYPE_RECT => 0,
            _ => value,
        };
        send_ctrl_event(dev, &control, value, changes, Some(from)).await;
    }
}

/// `uvc_ctrl_set_handle`: the camera says later when it has set those of `taken`
/// that take time, and `from` is the file that knows of the value.
fn note_setter(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    taken: &[u32],
    from: &Arc<IrqSafeSpinLock<FdEvents>>,
) {
    let mut g = dev.lock();
    for id in taken {
        let control = g.control_with(*id);
        if control.is_some_and(|c| c.info & INFO_ASYNCHRONOUS != 0) {
            g.setters.retain(|(other, _)| other != id);
            g.setters.push((*id, Arc::downgrade(from)));
        }
    }
}

/// `uvc_ctrl_status_event`: the camera of `/dev/video<node>` says that the control
/// of `place`, a unit and a selector, has another value, `data`. All files that
/// subscribed to one of its fields hear of it, but the one that set the control.
pub async fn control_changed(node: usize, place: (u8, u8), data: &[u8]) {
    let Some(dev) = crate::devfs_bridge::get_device(node) else {
        return;
    };
    // The first node of its chain hears it for all.
    if dev.lock().chain.is_some() {
        return;
    }
    let turn = dev.lock().control_lock.clone();
    let _turn = turn.lock().await;
    let (changed, from) = {
        let mut g = dev.lock();
        let changed = g.values_in(place, data);
        let is_changed = |id: u32| changed.iter().any(|(other, _)| other.id == id);
        let set = g.setters.iter().find(|(id, _)| is_changed(*id));
        let from = set.and_then(|(_, file)| file.upgrade());
        g.setters.retain(|(id, _)| !is_changed(*id));
        g.unload(place);
        for (control, value) in &changed {
            note_value(&mut g, control, *value);
        }
        (changed, from)
    };
    for (control, value) in changed {
        for slave in slaves_of(&control) {
            send_slave_event(&dev, &control, *slave, from.as_ref()).await;
        }
        let changes = V4L2_EVENT_CTRL_CH_VALUE;
        send_ctrl_event(&dev, &control, value, changes, from.as_ref()).await;
    }
}

/// `uvc_ctrl_send_slave_event`: control `master` changed, which decides about `slave` of
/// its unit, and with it perhaps the value that the camera has for that one.
async fn send_slave_event(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    master: &ControlState,
    slave: ControlId,
    from: Option<&Arc<IrqSafeSpinLock<FdEvents>>>,
) {
    let slave = beside(&dev.lock().controls, master, slave.v4l2_id());
    let Some(slave) = slave else {
        return;
    };
    let (value, changes) = match current_value(dev, &slave).await {
        Ok(value) => (value, V4L2_EVENT_CTRL_CH_FLAGS | V4L2_EVENT_CTRL_CH_VALUE),
        Err(_) => (0, V4L2_EVENT_CTRL_CH_FLAGS),
    };
    send_ctrl_event(dev, &slave, value, changes, from).await;
}

/// `uvc_ctrl_send_event`: tell every file that subscribed to `control` that it is
/// `value`. The file `from` knows the value that it set, but not what else came of that.
async fn send_ctrl_event(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    control: &ControlState,
    value: i32,
    changes: u32,
    from: Option<&Arc<IrqSafeSpinLock<FdEvents>>>,
) {
    let heard = {
        let g = dev.lock();
        // Nobody can subscribe to one whose id is that of a control of another unit.
        let own = g.control_with(control.id).map(|c| c.place) == Some(control.place);
        let mut files = g.listeners.iter().filter_map(|file| file.upgrade());
        own && files.any(|file| file.lock().hears(control.id))
    };
    if !heard {
        return;
    }
    let payload = ctrl_event(dev, control, value, changes).await;
    let value_alone = changes & V4L2_EVENT_CTRL_CH_FLAGS == 0;
    let mut g = dev.lock();
    g.listeners.retain(|file| {
        let file = file.upgrade();
        if let Some(file) = &file {
            let own = from.is_some_and(|from| Arc::ptr_eq(file, from));
            file.lock().queue(control.id, payload, own && value_alone);
        }
        file.is_some()
    });
    g.wake_subscribers();
}

/// `uvc_ctrl_fill_event`: `struct v4l2_event_ctrl` for `control`, in the 64 bytes that
/// `v4l2_event` has for it.
async fn ctrl_event(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    control: &ControlState,
    value: i32,
    changes: u32,
) -> [u8; 64] {
    // Without an answer about the control that decides, there are no limits.
    let c = queried(dev, *control).await.unwrap_or(ControlState {
        min: 0,
        max: 0,
        step: 0,
        default: 0,
        ..*control
    });
    let mut p = [0u8; 64];
    wr_u32(&mut p, 0, changes); // changes
    wr_u32(&mut p, 4, c.ctrl_type); // type
    wr_i32(&mut p, 8, value); // value (union @8)
    wr_u32(&mut p, 16, c.flags); // flags
    wr_i32(&mut p, 20, c.min); // minimum
    wr_i32(&mut p, 24, c.max); // maximum
    wr_i32(&mut p, 28, c.step); // step
    wr_i32(&mut p, 32, c.default); // default_value
    p
}

/// `uvc_map_get_name`: V4L2's name for a control that is one of its own.
fn write_name(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, c: &ControlState, b: &mut [u8]) {
    let g = dev.lock();
    let name = match (names::control(c.id), g.mapping_of(c)) {
        (Some(name), _) => name,
        (None, Some(mapping)) => return wr_cstr(b, 8, 32, mapping.name()),
        (None, None) => c.name,
    };
    wr_cstr(b, 8, 32, name); // name[32]
}

async fn queryctrl(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let c = match find_ctrl(dev, rd_u32(b, 0)).await {
        Ok(control) => control,
        Err(e) => return errno(e),
    };
    wr_u32(b, 0, c.id); // id (resolved, for NEXT_CTRL)
    wr_u32(b, 4, c.ctrl_type); // type
    write_name(dev, &c, b);
    wr_i32(b, 40, c.min); // minimum
    wr_i32(b, 44, c.max); // maximum
    wr_i32(b, 48, c.step); // step
    wr_i32(b, 52, c.default); // default_value
    wr_u32(b, 56, c.flags); // flags
    0
}

/// `uvc_query_v4l2_ctrl`: resolve a `QUERYCTRL`/`QUERY_EXT_CTRL` id: the control itself,
/// or with `V4L2_CTRL_FLAG_NEXT_CTRL` and `NEXT_COMPOUND` the one with the smallest id
/// above it, of those that are a number or of the others. The heading of a class comes
/// before the first of its numbers.
async fn find_ctrl(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    raw_id: u32,
) -> Result<ControlState, i64> {
    let turn = dev.lock().control_lock.clone();
    let turn = interruptible(turn.lock()).await;
    let _turn = turn.ok_or(ERESTARTSYS)?;
    let next = raw_id & V4L2_CTRL_FLAG_NEXT_CTRL != 0;
    let compound = raw_id & V4L2_CTRL_FLAG_NEXT_COMPOUND != 0;
    let id = raw_id & !(V4L2_CTRL_FLAG_NEXT_CTRL | V4L2_CTRL_FLAG_NEXT_COMPOUND);
    let found = {
        let g = dev.lock();
        if next || compound {
            let asked = |c: &&ControlState| match c.ctrl_type {
                V4L2_CTRL_TYPE_RECT => compound,
                _ => next,
            };
            let above = g.controls.iter().filter(|c| c.id > id).filter(asked);
            let found = above.min_by_key(|c| c.id).copied();
            let heading = headings(&g.controls).find(|heading| {
                next && heading.id > id && found.is_some_and(|found| heading.id < found.id)
            });
            heading.or(found)
        } else {
            listed(&g.controls, id)
        }
    };
    if found.is_none() && !next && !compound {
        crate::uvc_dbg!(Control, "Control 0x{id:08x} not found");
    }
    queried(dev, found.ok_or(EINVAL)?).await
}

/// `VIDIOC_QUERY_EXT_CTRL`: the 64-bit form of `QUERYCTRL` that v4l2-ctl and
/// libv4l2 try first. Every control is a single element, of 32 bits or a rectangle.
async fn query_ext_ctrl(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let c = match find_ctrl(dev, rd_u32(b, 0)).await {
        Ok(control) => control,
        Err(e) => return errno(e),
    };
    for byte in b.iter_mut() {
        *byte = 0;
    }
    wr_u32(b, 0, c.id); // id
    wr_u32(b, 4, c.ctrl_type); // type
    write_name(dev, &c, b);
    wr_i64(b, 40, i64::from(c.min)); // minimum
    wr_i64(b, 48, i64::from(c.max)); // maximum
    wr_i64(b, 56, i64::from(c.step)); // step
    wr_i64(b, 64, i64::from(c.default)); // default_value
    wr_u32(b, 72, c.flags); // flags
    let size = match c.ctrl_type {
        V4L2_CTRL_TYPE_RECT => SZ_RECT as u32,
        _ => 4,
    };
    wr_u32(b, 76, size); // elem_size
    wr_u32(b, 80, 1); // elems
    wr_u32(b, 84, 0); // nr_of_dims
    0
}

/// `VIDIOC_QUERYMENU`: the name of item `index` of menu control `id`.
/// `EINVAL` for a non-menu control or an item the camera does not offer,
/// which is how applications skip the gaps in a menu (v4l2-ctrls-api.c
/// `v4l2_querymenu()`).
async fn querymenu(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let id = rd_u32(b, 0);
    let index = rd_u32(b, 4);
    let turn = dev.lock().control_lock.clone();
    let Some(_turn) = interruptible(turn.lock()).await else {
        return errno(ERESTARTSYS);
    };
    let (control, mapped) = {
        let g = dev.lock();
        let Some(control) = g.control_with(id) else {
            return errno(EINVAL);
        };
        (control, g.mapping_of(&control))
    };
    // What is no item of the menu needs no answer of the camera.
    if control.ctrl_type != V4L2_CTRL_TYPE_MENU
        || index >= 64
        || control.menu_mask & (1u64 << index) == 0
    {
        return errno(EINVAL);
    }
    let control = if tells_items(&control, mapped.as_deref()) {
        match limited(dev, &control).await {
            Ok(limited) => limited,
            Err(e) => return errno(e),
        }
    } else {
        control
    };
    let there = control.menu_mask & (1u64 << index) != 0;
    let name = match &mapped {
        Some(mapping) => mapping.item_name(index),
        None => control.menu_item(index),
    };
    let Some(name) = name.filter(|_| there) else {
        return errno(EINVAL);
    };
    b[8..].fill(0);
    wr_cstr(b, 8, 32, name); // name[32]
    0
}

/// `check_ext_ctrls`: whether `which` goes with `op` and with the controls that
/// are named. The error is the `error_idx` of the request.
fn check_which(op: ExtCtrlOp, which: u32, wanted: &[(u32, i32)]) -> Result<(), u32> {
    let count = wanted.len() as u32;
    match which {
        V4L2_CTRL_WHICH_CUR_VAL => return Ok(()),
        // They cannot be changed.
        V4L2_CTRL_WHICH_DEF_VAL | V4L2_CTRL_WHICH_MIN_VAL | V4L2_CTRL_WHICH_MAX_VAL => {
            return if op == ExtCtrlOp::Get {
                Ok(())
            } else {
                Err(count)
            };
        }
        V4L2_CTRL_WHICH_REQUEST_VAL => return Err(count),
        _ => {}
    }
    match wanted.iter().position(|(id, _)| class_of(*id) != which) {
        Some(at) if op == ExtCtrlOp::Try => Err(at as u32),
        Some(_) => Err(count),
        None => Ok(()),
    }
}

/// `VIDIOC_G/S/TRY_EXT_CTRLS`: the `v4l2_ext_controls` in `b`, whose controls
/// are in an array in the caller's memory. All of the request is written back,
/// also if it fails, so that the application sees where. The array is the same in
/// the 32-bit ABI, but for the addresses in it.
async fn ext_ctrls(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
    op: ExtCtrlOp,
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> Result<u64, FsError> {
    let (which, count) = (rd_u32(b, 0), rd_u32(b, 4));
    let address = rd_u64(b, 24);
    let mut array = vec![0u8; count as usize * SZ_EXT_CONTROL];
    if count != 0 {
        ctx.read(address, &mut array)?;
    }
    let entries = array.chunks_exact(SZ_EXT_CONTROL);
    let mut wanted: Vec<(u32, i32)> = entries.map(|e| (rd_u32(e, 0), rd_i32(e, 12))).collect();
    // `v4l2_compat_get_array_args`: a 32-bit program has shorter addresses.
    let short = ctx.in_compat_syscall();
    let places = array.chunks_exact(SZ_EXT_CONTROL).map(|e| {
        let address = if short {
            u64::from(rd_u32(e, 12))
        } else {
            rd_u64(e, 12)
        };
        (rd_u32(e, 4), address)
    });
    let mut payloads = Payloads {
        ctx,
        places: places.collect(),
    };
    let done = match check_which(op, which, &wanted) {
        Ok(()) => access_controls(dev, op, which, &mut wanted, &mut payloads, events).await,
        Err(index) => Err((EINVAL, index)),
    };
    let entries = array.chunks_exact_mut(SZ_EXT_CONTROL);
    // A program that has too little room for a value learns how much there has to be.
    for ((e, (_, value)), (size, _)) in entries.zip(&wanted).zip(&payloads.places) {
        wr_u32(e, 4, *size); // size
        wr_u32(e, 8, 0); // reserved2
        wr_i32(e, 12, *value); // value, or the low half of ptr
    }
    let (ret, index) = match done {
        Ok(()) => (0, 0),
        Err((e, index)) => (errno(e), index),
    };
    wr_u32(b, 8, index); // error_idx
    wr_u32(b, 16, 0); // reserved
    if count != 0 {
        ctx.write(address, &array)?;
    }
    Ok(ret)
}

/// `uvc_ioctl_subscribe_event`: from now on the file hears of the changes of a
/// control, and with `V4L2_EVENT_SUB_FL_SEND_INITIAL` also what it is now.
async fn subscribe_event(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    events: &Arc<IrqSafeSpinLock<FdEvents>>,
) -> u64 {
    let (id, flags) = (rd_u32(b, 4), rd_u32(b, 8));
    if rd_u32(b, 0) != V4L2_EVENT_CTRL {
        return errno(EINVAL);
    }
    let turn = dev.lock().control_lock.clone();
    let Some(_turn) = interruptible(turn.lock()).await else {
        return errno(ERESTARTSYS);
    };
    let initial = flags & V4L2_EVENT_SUB_FL_SEND_INITIAL != 0;
    // `v4l2_event_subscribe`: one that is there stays as it is.
    if events.lock().hears(id) {
        return 0;
    }
    let Some(control) = listed(&dev.lock().controls, id) else {
        return errno(EINVAL);
    };
    // A heading is subscribed to, but nothing ever comes of it.
    let first = if initial && control.ctrl_type != V4L2_CTRL_TYPE_CTRL_CLASS {
        let _use = CameraUse::of(dev);
        let (value, changes) = match current_value(dev, &control).await {
            Ok(value) => (value, V4L2_EVENT_CTRL_CH_FLAGS | V4L2_EVENT_CTRL_CH_VALUE),
            Err(_) => (0, V4L2_EVENT_CTRL_CH_FLAGS),
        };
        Some(ctrl_event(dev, &control, value, changes).await)
    } else {
        None
    };
    // A program decides how many files listen.
    let mut g = narf_lib::sync::lock_with_spare_in(|| dev.lock(), |g| &mut g.listeners, 1);
    let mut file = events.lock();
    file.subs.push(Subscription {
        id,
        feedback: flags & V4L2_EVENT_SUB_FL_ALLOW_FEEDBACK != 0,
        pending: None,
    });
    if let Some(payload) = first {
        file.queue(id, payload, false);
    }
    drop(file);
    let mut listeners = g.listeners.iter();
    let known = listeners.any(|file| core::ptr::eq(file.as_ptr(), Arc::as_ptr(events)));
    if !known {
        g.listeners.retain(|file| file.strong_count() != 0);
        g.listeners.push(Arc::downgrade(events));
    }
    g.wake_subscribers();
    0
}

/// `v4l2_event_unsubscribe`: forget one subscription, or all with
/// `V4L2_EVENT_ALL`, and the events that were not dequeued with it.
fn unsubscribe_event(b: &mut [u8], events: &IrqSafeSpinLock<FdEvents>) -> u64 {
    let (ev_type, id) = (rd_u32(b, 0), rd_u32(b, 4));
    let mut file = events.lock();
    file.subs
        .retain(|sub| ev_type != V4L2_EVENT_ALL && (ev_type != V4L2_EVENT_CTRL || sub.id != id));
    0
}

/// A `DQEVENT` that waits on the device's readiness cell.
struct EventWait {
    readiness: Arc<Readiness>,
    id: u64,
}

impl EventWait {
    fn new(readiness: Arc<Readiness>) -> Self {
        // Apart from the task ids that `poll` registers by.
        static NEXT: AtomicU64 = AtomicU64::new(1 << 62);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        EventWait { readiness, id }
    }
}

impl Drop for EventWait {
    fn drop(&mut self) {
        self.readiness.disarm(self.id);
    }
}

/// `v4l2_event_dequeue`: the oldest event of the file. Without one it waits,
/// unless the file is `O_NONBLOCK`.
async fn dqevent(
    dev: &Arc<IrqSafeSpinLock<VideoDevice>>,
    b: &mut [u8],
    ctx: &dyn IoctlContext,
    events: &IrqSafeSpinLock<FdEvents>,
) -> Result<u64, FsError> {
    let wait = EventWait::new(dev.lock().readiness.clone());
    loop {
        let event = events.lock().dequeue();
        if let Some((id, event, pending)) = event {
            b.fill(0);
            wr_u32(b, 0, V4L2_EVENT_CTRL); // type
            b[8..8 + 64].copy_from_slice(&event.payload); // u
            wr_u32(b, 72, pending); // pending
            wr_u32(b, 76, event.seq); // sequence
            wr_u64(b, 80, event.at_ns / 1_000_000_000); // timestamp.tv_sec
            wr_u64(b, 88, event.at_ns % 1_000_000_000); // timestamp.tv_nsec
            wr_u32(b, 96, id); // id
            return Ok(0);
        }
        if ctx.nonblocking() {
            return Ok(errno(ENOENT));
        }
        let over = core::future::poll_fn(|cx| {
            // The waker is there before the look, so no event gets past it.
            let _ = wait.readiness.arm(wait.id, POLL_PRI, cx.waker());
            if events.lock().has_events() {
                Poll::Ready(())
            } else {
                Poll::Pending
            }
        });
        if interruptible(over).await.is_none() {
            return Err(FsError::Restart);
        }
    }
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
    let (w, h) = frame_dims(dev);
    wr_rect(b, 4, 0, 0, w, h); // bounds
    wr_rect(b, 20, 0, 0, w, h); // defrect
    wr_u32(b, 36, 1); // pixelaspect.numerator
    wr_u32(b, 40, 1); // pixelaspect.denominator
    0
}

/// `uvc_ioctl_g_selection`: what a camera could crop, which is the whole
/// frame. It crops nothing, so there is no crop rectangle to ask for.
fn g_selection(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    if !matches!(
        rd_u32(b, 4),
        V4L2_SEL_TGT_CROP_DEFAULT | V4L2_SEL_TGT_CROP_BOUNDS
    ) {
        return errno(EINVAL);
    }
    let (w, h) = frame_dims(dev);
    wr_rect(b, 12, 0, 0, w, h); // r
    0
}

/// `uvc_ioctl_enum_input`: the inputs that the selector unit has, or the one that
/// there is.
fn enuminput(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let index = rd_u32(b, 0) as usize;
    let g = dev.lock();
    let input = match g.camera.inputs.get(index) {
        Some(Some((name, camera))) => (name.as_str(), *camera),
        None if index == 0 && g.camera.inputs.is_empty() => ("Camera", true),
        _ => return errno(EINVAL),
    };
    b[4..].fill(0);
    wr_cstr(b, 4, 32, input.0); // name[32]
    if input.1 {
        wr_u32(b, 36, V4L2_INPUT_TYPE_CAMERA); // type
    }
    0
}

/// `UVC_SU_INPUT_SELECT_CONTROL`
const INPUT_SELECT: u8 = 1;

/// The selector unit of the camera, with how many inputs it has. `None` if there
/// is nothing to choose.
fn selector(dev: &Arc<IrqSafeSpinLock<VideoDevice>>) -> Option<(Arc<dyn ExtensionUnits>, u8, u32)> {
    let g = dev.lock();
    let units = g.extension_units.clone()?;
    Some((units, g.camera.selector?, g.camera.inputs.len() as u32))
}

/// `uvc_ioctl_g_input`.
async fn g_input(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    let mut input = 0;
    if let Some((units, unit, _)) = selector(dev) {
        let answer = units.query(extension_unit::GET_CUR, unit, INPUT_SELECT, vec![0]);
        match answer.await.as_deref() {
            // The unit counts from 1.
            Ok(&[pin]) => input = u32::from(pin).wrapping_sub(1),
            Ok(_) => return errno(EIO),
            Err(e) => return errno(*e),
        }
    }
    wr_u32(b, 0, input);
    0
}

/// `uvc_ioctl_s_input`.
async fn s_input(dev: &Arc<IrqSafeSpinLock<VideoDevice>>, b: &mut [u8]) -> u64 {
    if !dev.lock().buffers.is_empty() {
        return errno(EBUSY);
    }
    let input = rd_u32(b, 0);
    let Some((units, unit, inputs)) = selector(dev) else {
        return if input == 0 { 0 } else { errno(EINVAL) };
    };
    if input >= inputs {
        return errno(EINVAL);
    }
    let pin = vec![input as u8 + 1];
    let set = units.query(extension_unit::SET_CUR, unit, INPUT_SELECT, pin);
    match set.await {
        Ok(_) => 0,
        Err(e) => errno(e),
    }
}
