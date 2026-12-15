// SPDX-License-Identifier: GPL-2.0-or-later
// SPDX-FileCopyrightText: NARF contributors
// Linux kernel credits: see LICENSES.md.

//! Module-backed `/dev/video<N>` nodes.
//!
//! A loadable UVC driver (`uvcvideo.ko`) owns the camera hardware through
//! the module USB datapath (`module_datapath`). This file gives it the V4L2
//! side: the same `/dev/video<N>` node the built-in binder publishes, with
//! the hardware hooks (`StreamOps`) forwarded to module text.
//!
//! ## Model
//!
//! * **Register.** The node's format table is built here, by the kernel,
//!   from the VideoStreaming descriptors of the configuration the device
//!   was probed with, through the same codec and the same
//!   `uvc_to_v4l2_formats` mapping the built-in binder uses. A module names
//!   only which streaming interface backs the node; it never hands the
//!   kernel a format table.
//! * **STREAMON / STREAMOFF.** The V4L2 layer awaits the node's
//!   `StreamOps`. Each hook records one request (start with the
//!   `S_FMT`-committed format, or stop), bumps the node's sequence number,
//!   runs the module's event callback (task context, module gate) and waits
//!   for the module to answer that sequence number with
//!   `narf_usb_video_done`, so a failed PROBE/COMMIT fails `STREAMON` just
//!   as it does built in (#1243: no silent black stream). The module reads
//!   the request with `narf_usb_video_request`.
//! * **Frames.** The module delivers whole reassembled frames with
//!   `narf_usb_video_frame`; they are copied into the node exactly as the
//!   built-in capture pump's `deliver_frame` does.
//! * **Teardown.** Retiring the module's USB context (detach, declined
//!   probe, unload) withdraws the node.
//!
//! Linux reference: `uvc_v4l2_streamon()` / `uvc_video_start_streaming()`
//! in `drivers/media/usb/uvc/uvc_v4l2.c` and `uvc_video.c`, where STREAMON
//! likewise fails when the device refuses the committed format.

use alloc::boxed::Box;
use alloc::vec::Vec;

use narf_bus::module_usb::{self, Completion};
use narf_drivers_video::devfs_bridge;
use narf_drivers_video::v4l2_ioctl::{PixFormat, StreamHookFuture, StreamOps};
use narf_lib::sync::IrqSafeSpinLock;

const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EAGAIN: i32 = -11;
const ETIMEDOUT: i32 = -110;

/// `narf_usb_video_request` op: start streaming the request's format.
pub const VIDEO_OP_START: u32 = 1;
/// `narf_usb_video_request` op: stop streaming.
pub const VIDEO_OP_STOP: u32 = 2;

/// How long STREAMON/STREAMOFF wait for the module's answer. A UVC
/// PROBE/COMMIT plus `SET_INTERFACE` is a handful of control transfers;
/// five seconds is far past any device's answer and still bounds an ioctl
/// whose module never answers.
const ANSWER_TIMEOUT_NS: u64 = 5_000_000_000;

struct Port {
    node: u32,
    owner: u64,
    token: u64,
    event: Completion,
    /// Sequence number of the latest request; never 0 once one was made.
    seq: u32,
    op: u32,
    format: PixFormat,
    /// The latest request still waits for the module's answer.
    pending: bool,
    /// `(seq, status)` of the latest answer.
    answer: Option<(u32, i32)>,
}

static PORTS: IrqSafeSpinLock<Vec<Port>> = IrqSafeSpinLock::new(Vec::new());

static MODULE_STREAM_OPS: StreamOps = StreamOps { start, stop };

/// Publish `/dev/video<N>` for the streaming interface `vs_iface` of a
/// module-driven device whose configuration descriptor is `config`.
/// `-EINVAL` when `vs_iface` is not the device's UVC VideoStreaming
/// interface or its descriptors advertise no format the V4L2 layer maps.
pub(crate) fn register(
    owner: u64,
    token: u64,
    config: &[u8],
    vs_iface: u8,
    event: Completion,
) -> Result<u32, i32> {
    if event.callback.is_none() {
        return Err(EINVAL);
    }
    let probe = narf_drivers_video::uvc::probe_uvc(config).map_err(|_| EINVAL)?;
    if probe.vs_interface != vs_iface {
        return Err(EINVAL);
    }
    let stream_formats = narf_drivers_video::uvc::parse_streaming_descriptors(&probe.vs_cs_blob)
        .map_err(|_| EINVAL)?;
    let formats = narf_drivers_video::v4l2_ioctl::uvc_to_v4l2_formats(&stream_formats);
    // No silent fallback to the default table: a node advertising formats
    // the camera cannot stream would only fail later, at STREAMON.
    if formats.is_empty() {
        return Err(EINVAL);
    }
    let node = devfs_bridge::register_video_with_formats("USB Video Device", formats);
    // Controls are not forwarded to modules yet: advertise none rather
    // than the synthetic default table.
    devfs_bridge::set_controls(node, Vec::new());
    devfs_bridge::set_stream_ops(node, MODULE_STREAM_OPS);
    let node = node as u32;
    PORTS.lock().push(Port {
        node,
        owner,
        token,
        event,
        seq: 0,
        op: 0,
        format: PixFormat {
            width: 0,
            height: 0,
            fourcc: 0,
        },
        pending: false,
        answer: None,
    });
    Ok(node)
}

/// Withdraw a module's node (context retired). Any STREAMON/STREAMOFF still
/// waiting on the module fails with `ENODEV`.
pub(crate) fn retire(owner: u64, token: u64, node: u32) {
    PORTS
        .lock()
        .retain(|p| !(p.owner == owner && p.token == token && p.node == node));
    devfs_bridge::unregister_video(node as usize);
}

fn owned<T>(
    owner: u64,
    token: u64,
    node: u32,
    f: impl FnOnce(&mut Port) -> Result<T, i32>,
) -> Result<T, i32> {
    let mut ports = PORTS.lock();
    let port = ports
        .iter_mut()
        .find(|p| p.node == node && p.owner == owner && p.token == token)
        .ok_or(ENODEV)?;
    f(port)
}

/// The request the module should act on: `[seq, op, fourcc, width,
/// height]`. `-EAGAIN` when none is waiting for an answer.
pub(crate) fn request(owner: u64, token: u64, node: u32) -> Result<[u32; 5], i32> {
    owned(owner, token, node, |p| {
        if !p.pending {
            return Err(EAGAIN);
        }
        Ok([
            p.seq,
            p.op,
            p.format.fourcc,
            p.format.width,
            p.format.height,
        ])
    })
}

/// The module's answer to request `seq`: 0, or a negative errno that
/// fails the ioctl. `-EINVAL` for a stale or unknown sequence number or a
/// positive status.
pub(crate) fn done(owner: u64, token: u64, node: u32, seq: u32, status: i32) -> i32 {
    owned(owner, token, node, |p| {
        if status > 0 || !p.pending || p.seq != seq {
            return Err(EINVAL);
        }
        p.pending = false;
        p.answer = Some((seq, status));
        Ok(())
    })
    .err()
    .unwrap_or(0)
}

/// Deliver one whole frame to the node's readers.
pub(crate) fn frame(owner: u64, token: u64, node: u32, data: &[u8]) -> i32 {
    if let Err(e) = owned(owner, token, node, |_| Ok(())) {
        return e;
    }
    let Some(dev) = devfs_bridge::get_device(node as usize) else {
        return ENODEV;
    };
    let copy = data.to_vec();
    dev.lock().deliver_frame(copy);
    0
}

fn start(node: usize, format: PixFormat) -> StreamHookFuture {
    Box::pin(ask(node, VIDEO_OP_START, format))
}

fn stop(node: usize) -> StreamHookFuture {
    Box::pin(ask(
        node,
        VIDEO_OP_STOP,
        PixFormat {
            width: 0,
            height: 0,
            fourcc: 0,
        },
    ))
}

/// Post one request to the module that owns `node` and wait for its answer.
/// `Err` carries the positive errno the ioctl fails with.
async fn ask(node: usize, op: u32, format: PixFormat) -> Result<(), i64> {
    let Ok(node) = u32::try_from(node) else {
        return Err(i64::from(-ENODEV));
    };
    let (owner, event, seq) = {
        let mut ports = PORTS.lock();
        let Some(port) = ports.iter_mut().find(|p| p.node == node) else {
            return Err(i64::from(-ENODEV));
        };
        port.seq = port.seq.wrapping_add(1).max(1);
        port.op = op;
        port.format = format;
        port.pending = true;
        port.answer = None;
        (port.owner, port.event, port.seq)
    };
    if let Some(callback) = event.callback {
        if module_usb::call_module_usb_callback(owner, callback, event.cookie) == ENODEV {
            return Err(i64::from(-ENODEV));
        }
    }
    let deadline = narf_time::Deadline::after_ns(ANSWER_TIMEOUT_NS);
    loop {
        let state = {
            let mut ports = PORTS.lock();
            match ports.iter_mut().find(|p| p.node == node) {
                None => Some(ENODEV),
                Some(p) => match p.answer {
                    Some((s, status)) if s == seq => Some(status),
                    _ if p.seq != seq => Some(EAGAIN), // superseded
                    _ if deadline.expired() => {
                        p.pending = false;
                        Some(ETIMEDOUT)
                    }
                    _ => None,
                },
            }
        };
        match state {
            Some(0) => return Ok(()),
            Some(status) => return Err(i64::from(-status)),
            None => narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await,
        }
    }
}

#[doc(hidden)]
/// Test-only: number of live module video nodes.
pub fn __port_count_for_test() -> usize {
    PORTS.lock().len()
}

#[doc(hidden)]
/// Test-only: run the node's STREAMON hook (what `VIDIOC_STREAMON` awaits).
pub fn __start_for_test(node: u32, format: PixFormat) -> StreamHookFuture {
    start(node as usize, format)
}
