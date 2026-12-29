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
//! * **Formats.** The kernel also negotiates them itself, with the code the
//!   built-in binder uses ([`crate::uvc_probe`]): it sends the PROBE and COMMIT
//!   requests through the control relay below, to unit 0, which stands for the
//!   VideoStreaming interface.
//! * **STREAMON / STREAMOFF.** The V4L2 layer awaits the node's
//!   `StreamOps`. Each hook records one request (start what the camera was
//!   committed to, or stop), bumps the node's sequence number,
//!   runs the module's event callback (task context, module gate) and waits
//!   for the module to answer that sequence number with
//!   `narf_usb_video_done`, so a camera that does not start fails `STREAMON`
//!   just as it does built in (#1243: no silent black stream). The module
//!   reads the request with `narf_usb_video_request`.
//! * **Controls.** The kernel builds the node's V4L2 control list itself,
//!   from the VideoControl descriptors and the camera's own answers, with
//!   the same code the built-in binder uses ([`crate::uvc_ctrl`]): booleans,
//!   menus and integer ranges alike. It cannot reach the camera's EP0 while
//!   the module owns it, so every class request goes through a control
//!   relay: the kernel posts one request (`[seq, bRequest, selector, unit,
//!   length, data]`; a longer payload is read with
//!   `narf_usb_video_ctrl_data`), runs the module's event callback, and waits
//!   for `narf_usb_video_ctrl_done`. The relay carries one request at a time
//!   per node. The list is queried by a kernel task right after the node is
//!   published, so it fills in shortly after the camera appears; until then
//!   the node advertises no controls.
//! * **Frames.** The module puts frames together with the decoder that the
//!   built-in capture pump uses ([`narf_drivers_video::uvc::Decoder`]) and
//!   delivers each with its number, its time and whether it is damaged
//!   (`narf_usb_video_frame`), which goes into the node as the pump's does.
//!   The payload headers go to the metadata node (`narf_usb_video_header`).
//! * **Status.** The kernel also listens to the status endpoint of the camera
//!   ([`crate::uvc_status`]), which the module has no use for: it configures the
//!   endpoint before it has the module carry the first request.
//! * **Teardown.** Retiring the module's USB context (detach, declined
//!   probe, unload) withdraws the node.
//!
//! Linux reference: `uvc_v4l2_streamon()` / `uvc_video_start_streaming()`
//! in `drivers/media/usb/uvc/uvc_v4l2.c` and `uvc_video.c`, where STREAMON
//! likewise fails when the device refuses the committed format.

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use narf_bus::module_usb::{self, Completion, VideoFrameInfo};
use narf_drivers_video::devfs_bridge;
use narf_drivers_video::uvc::commit::VsProbeCommit;
use narf_drivers_video::uvc::decode::DecoderConfig;
use narf_drivers_video::uvc::negotiate::Bandwidth;
use narf_drivers_video::uvc::quirks;
use narf_drivers_video::uvc::ControlId;
use narf_drivers_video::v4l2_ioctl::{
    ControlHookFuture, ControlOps, ExtensionUnit, ExtensionUnits, ProbeHookFuture, SetHookFuture,
    StreamHookFuture, StreamOps, UnitHookFuture,
};
use narf_lib::sync::{with_shared_alloc, SharedRegistryLock};

use crate::device::USBDevice;
use crate::uvc_probe::StreamingInterface;

const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const EAGAIN: i32 = -11;
const EPIPE: i32 = -32;
const ETIMEDOUT: i32 = -110;

/// The unit of a control request that goes to the VideoControl interface itself.
/// Unit 0 is the VideoStreaming interface.
const VC_INTERFACE: u16 = 0x100;

/// `narf_usb_video_request` op: start the stream the camera is committed to.
pub const VIDEO_OP_START: u32 = 1;
/// `narf_usb_video_request` op: stop streaming.
pub const VIDEO_OP_STOP: u32 = 2;
/// With [`VIDEO_OP_START`]: all frames have as many bytes as the request says.
/// The bits of [`quirks::DECODING`] go with it too.
pub const VIDEO_START_FIXED: u32 = 1 << 8;

/// How long STREAMON/STREAMOFF wait for the module's answer. `SET_INTERFACE`
/// is a control transfer; five seconds is far past any device's answer and
/// still bounds an ioctl whose module never answers.
const ANSWER_TIMEOUT_NS: u64 = 5_000_000_000;

/// How long one relayed control request may take, queueing behind another
/// included. A control transfer completes in milliseconds; one second still
/// bounds a `VIDIOC_G_CTRL` whose module never answers.
const CTRL_TIMEOUT_NS: u64 = 1_000_000_000;

/// Largest payload a relayed control request carries.
pub const CTRL_MAX: usize = module_usb::MAX_VIDEO_CTRL;

/// One relayed answer: `(seq, status, data)`.
type CtrlAnswer = (u32, i32, Vec<u8>);

/// Answers kept for waiters that have not collected theirs yet. Each waiter
/// removes its own; the oldest are dropped past this many (a waiter whose
/// future was dropped never collects).
const CTRL_ANSWERS: usize = 8;

/// The control relay of one node: one request in flight at a time.
#[derive(Default)]
struct CtrlChannel {
    /// Sequence number of the latest request; never 0 once one was made.
    seq: u32,
    /// `[bRequest, selector, unit, length]` of the latest request.
    words: [u32; 4],
    /// What the latest request sends, if it is a SET_CUR.
    data: Vec<u8>,
    /// The latest request still waits for the module's answer.
    pending: bool,
    /// When the latest request stops holding the channel even if the
    /// module never answers it (its waiter may be gone).
    expires: Option<narf_time::Deadline>,
    /// Answers not yet collected by their waiters, oldest first. Keyed by
    /// sequence number, so posting the next request never discards the
    /// answer to the previous one before its waiter reads it.
    answers: VecDeque<CtrlAnswer>,
}
struct Port {
    node: u32,
    owner: u64,
    token: u64,
    event: Completion,
    /// Sequence number of the latest request; never 0 once one was made.
    seq: u32,
    op: u32,
    /// `dwMaxPayloadTransferSize` and `dwMaxVideoFrameSize` of the stream
    /// that the latest start request asks for.
    stream: [u32; 2],
    /// The latest request still waits for the module's answer.
    pending: bool,
    /// The kernel has the slot for the status endpoint, so that no request can
    /// go to the camera yet.
    opening: bool,
    /// `(seq, status)` of the latest answer.
    answer: Option<(u32, i32)>,
    /// The control relay.
    ctrl: CtrlChannel,
    /// What the PROBE and COMMIT controls depend on.
    streaming: Arc<StreamingInterface>,
    /// Unit ids the bound controls are addressed to, and each bound
    /// control's payload length.
    pu_unit_id: u8,
    ct_unit_id: u8,
    controls: Vec<(ControlId, u8)>,
}

/// Modules register ports and answer their requests, ioctls post them: what the
/// ports hold is shared memory.
static PORTS: SharedRegistryLock<Vec<Port>> = SharedRegistryLock::new(Vec::new());

static MODULE_STREAM_OPS: StreamOps = StreamOps { probe, start, stop };

static MODULE_CONTROL_OPS: ControlOps = ControlOps {
    get: control_get,
    set: control_set,
};

/// What the USB stack knows of a module's camera.
#[derive(Clone, Debug, Default)]
pub(crate) struct DeviceFacts {
    /// The device itself, for its status endpoint.
    pub(crate) usb: Option<Arc<USBDevice>>,
    pub(crate) known: quirks::Known,
    /// It is a RealSense D4xx.
    pub(crate) d4xx: bool,
    /// The controller and the slot that it is at.
    pub(crate) place: (u8, u8),
    pub(crate) high_speed: bool,
}

/// Publish `/dev/video<N>` for the streaming interface `vs_iface` of a
/// module-driven device whose configuration descriptor is `config`.
/// `-EINVAL` when `vs_iface` is not the device's UVC VideoStreaming
/// interface or its descriptors advertise no format the V4L2 layer maps.
pub(crate) fn register(
    owner: u64,
    token: u64,
    config: &[u8],
    device: DeviceFacts,
    vs_iface: u8,
    event: Completion,
) -> Result<u32, i32> {
    if event.callback.is_none() {
        return Err(EINVAL);
    }
    let device = DeviceFacts {
        known: crate::uvc_params::with_forced_quirks(device.known),
        ..device
    };
    let probe = narf_drivers_video::uvc::probe_uvc(config).map_err(|_| EINVAL)?;
    if probe.vs_interface != vs_iface {
        return Err(EINVAL);
    }
    // The port keeps these.
    let stream_formats = with_shared_alloc(|| {
        let mut formats = narf_drivers_video::uvc::parse_streaming_descriptors(&probe.vs_cs_blob)?;
        quirks::correct_formats(device.known, &mut formats);
        Ok::<_, narf_drivers_video::uvc::StreamingError>(formats)
    })
    .map_err(|_| EINVAL)?;
    let formats = narf_drivers_video::v4l2_ioctl::uvc_to_v4l2_formats(&stream_formats);
    // No silent fallback to the default table: a node advertising formats
    // the camera cannot stream would only fail later, at STREAMON.
    if formats.is_empty() {
        return Err(EINVAL);
    }
    let (ct, pu) = crate::uvc::parse_vc_control_units(&probe.vc_cs_blob);
    let (ct_unit_id, ct_bitmap) = ct.unwrap_or((0, 0));
    let (pu_unit_id, pu_bitmap) = pu.unwrap_or((0, 0));
    let query = pu_bitmap != 0 || ct_bitmap != 0;
    let endpoints = crate::uvc::find_video_streaming_endpoints(config);
    let header = crate::uvc::VcHeader::parse(&probe.vc_cs_blob);
    let streaming = StreamingInterface {
        formats: stream_formats,
        uvc_version: match device.known.version {
            0 => header.map_or(0x0100, |header| header.bcd_uvc),
            version => version,
        },
        bandwidth: Bandwidth {
            most: crate::uvc::max_isochronous_payload(&endpoints, vs_iface),
            high_speed: device.high_speed,
            quirks: device.known.quirks,
        },
    };
    let camera = crate::uvc_names::describe(
        device.place,
        config,
        probe.vc_interface,
        &probe.vc_cs_blob,
        device.known.quirks,
    );
    let node = devfs_bridge::register_camera(camera, formats, None);
    // No synthetic default table: the controls the camera really has are
    // queried through the relay once the module can answer, and control
    // ioctls wait (bounded) for them, because applications enumerate
    // controls once, at open.
    if query {
        devfs_bridge::set_controls_pending(node);
    } else {
        devfs_bridge::set_controls(node, Vec::new());
    }
    devfs_bridge::set_stream_ops(node, MODULE_STREAM_OPS);
    devfs_bridge::set_control_ops(node, MODULE_CONTROL_OPS);
    let node = node as u32;
    let (quirks, high_speed, d4xx) = (device.known.quirks, device.high_speed, device.d4xx);
    let endpoint = crate::uvc_status::endpoint(config, probe.vc_interface, quirks, high_speed);
    let status = device.usb.zip(endpoint);
    push_port(node, owner, token, event, streaming, status.is_some());
    // Ioctls ask them.
    let own_units = crate::uvc_xu::units(&probe.vc_cs_blob);
    let units = with_shared_alloc(|| {
        let units = crate::uvc_xu::units(&probe.vc_cs_blob);
        Arc::new(CameraUnits { node, units })
    });
    devfs_bridge::set_extension_units(node as usize, units);
    narf_scheduler::spawn(async move {
        if let Some((device, endpoint)) = status {
            let camera = crate::uvc_status::ModuleCamera {
                owner,
                token,
                device,
            };
            camera.configure(endpoint).await;
            opened(node);
            narf_scheduler::spawn(crate::uvc_status::listen(camera, endpoint));
        }
        let pipe = RelayPipe::new(node);
        let msxu = crate::uvc_xu::has_msxu_metadata(&pipe, &own_units).await;
        crate::uvc_xu::add_metadata_formats(node as usize, d4xx, msxu);
        if query {
            install_controls(node, pu_unit_id, pu_bitmap, ct_unit_id, ct_bitmap).await;
        }
        start_from_defaults(node).await;
    });
    Ok(node)
}

/// Requests can go to the camera of `node` from now on.
fn opened(node: u32) {
    if let Some(port) = PORTS.lock().iter_mut().find(|p| p.node == node) {
        port.opening = false;
    }
}

/// The nodes of the camera that module `owner` was offered as `token`; `None` once
/// there are none.
pub(crate) fn nodes_of(owner: u64, token: u64) -> Option<Vec<usize>> {
    let ports = PORTS.lock();
    let own = ports
        .iter()
        .filter(|p| (p.owner, p.token) == (owner, token));
    let nodes: Vec<usize> = own.map(|p| p.node as usize).collect();
    (!nodes.is_empty()).then_some(nodes)
}

/// The controls of `node` with their lengths, and the ids of its Processing Unit
/// and its Camera Terminal.
pub(crate) fn bound_controls(node: usize) -> Option<crate::uvc_status::BoundControls> {
    let ports = PORTS.lock();
    let port = ports.iter().find(|p| p.node as usize == node)?;
    Some((port.controls.clone(), (port.pu_unit_id, port.ct_unit_id)))
}

fn push_port(
    node: u32,
    owner: u64,
    token: u64,
    event: Completion,
    streaming: StreamingInterface,
    opening: bool,
) {
    let streaming = with_shared_alloc(|| Arc::new(streaming));
    PORTS.lock().push(Port {
        node,
        owner,
        token,
        event,
        seq: 0,
        op: 0,
        stream: [0; 2],
        pending: false,
        opening,
        answer: None,
        ctrl: CtrlChannel::default(),
        streaming,
        pu_unit_id: 0,
        ct_unit_id: 0,
        controls: Vec::new(),
    });
}

/// Query the camera's controls through the relay and install them on the
/// node (V4L2 list) and the port (transfer targets).
async fn install_controls(
    node: u32,
    pu_unit_id: u8,
    pu_bitmap: u32,
    ct_unit_id: u8,
    ct_bitmap: u32,
) {
    let Ok(streaming) = streaming_of(node as usize) else {
        return; // withdrawn
    };
    let uvc_version = streaming.uvc_version;
    let pipe = RelayPipe::new(node);
    let bound = crate::uvc_ctrl::query_controls(
        &pipe,
        uvc_version,
        pu_unit_id,
        pu_bitmap,
        ct_unit_id,
        ct_bitmap,
    )
    .await;
    {
        let mut ports = PORTS.lock();
        let Some(port) = ports.iter_mut().find(|p| p.node == node) else {
            return; // withdrawn while querying
        };
        port.pu_unit_id = pu_unit_id;
        port.ct_unit_id = ct_unit_id;
        port.controls = bound.iter().map(|b| (b.id, b.len)).collect();
    }
    devfs_bridge::set_controls(node as usize, bound.iter().map(|b| b.state).collect());
}

/// Start the node from what the camera streams by default (`uvc_video_init`).
async fn start_from_defaults(node: u32) {
    let Ok(streaming) = streaming_of(node as usize) else {
        return; // withdrawn
    };
    let pipe = RelayPipe::new(node);
    let mut silent = false;
    let defaults = async {
        let control = streaming.defaults(&pipe).await;
        // As long as the module carries requests, it is the camera that does
        // not answer.
        silent = control.is_none() && !pipe.dead.load(Ordering::Relaxed);
        control
    };
    devfs_bridge::set_default_stream(node as usize, defaults).await;
    if silent {
        // Such a camera is of no use, and gets no node (`uvc_register_video`).
        PORTS.lock().retain(|p| p.node != node);
        devfs_bridge::unregister_video(node as usize);
    }
}

/// The streaming interface of `node`.
fn streaming_of(node: usize) -> Result<Arc<StreamingInterface>, i64> {
    let ports = PORTS.lock();
    let port = ports.iter().find(|p| p.node as usize == node);
    port.map(|p| p.streaming.clone()).ok_or(i64::from(-ENODEV))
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

/// The request the module should act on: `[seq, op, payload, frame]`.
/// `-EAGAIN` when none is waiting for an answer.
pub(crate) fn request(owner: u64, token: u64, node: u32) -> Result<[u32; 4], i32> {
    owned(owner, token, node, |p| {
        if !p.pending {
            return Err(EAGAIN);
        }
        let [payload, frame] = p.stream;
        Ok([p.seq, p.op, payload, frame])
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

/// Deliver one frame to the node's readers, or tell them that no more come.
pub(crate) fn frame(owner: u64, token: u64, node: u32, info: VideoFrameInfo, data: &[u8]) -> i32 {
    if let Err(e) = owned(owner, token, node, |_| Ok(())) {
        return e;
    }
    let Some(dev) = devfs_bridge::get_device(node as usize) else {
        return ENODEV;
    };
    let mut dev = dev.lock();
    if !info.ended {
        dev.deliver(data, info.sequence, info.timestamp, info.damaged);
    } else if dev.streaming {
        dev.set_queue_error();
    }
    0
}

/// Deliver one payload header to the metadata node beside the node.
pub(crate) fn header(
    owner: u64,
    token: u64,
    node: u32,
    when: u64,
    usb_frame: u16,
    header: &[u8],
) -> i32 {
    if let Err(e) = owned(owner, token, node, |_| Ok(())) {
        return e;
    }
    narf_drivers_video::v4l2_ioctl::deliver_header(node as usize, header, usb_frame, when);
    0
}

/// The control request waiting on the node: `[seq, bRequest, selector,
/// unit, length, data]` (`data` the first four bytes of the SET_CUR payload,
/// little-endian, 0 for a GET). `-EAGAIN` when none is waiting for an answer.
pub(crate) fn ctrl_request(owner: u64, token: u64, node: u32) -> Result<[u32; 6], i32> {
    owned(owner, token, node, |p| {
        if !p.ctrl.pending {
            return Err(EAGAIN);
        }
        let [request, selector, unit, len] = p.ctrl.words;
        let bytes = p.ctrl.data.iter().take(4).rev();
        let data = bytes.fold(0, |data, &byte| (data << 8) | u32::from(byte));
        Ok([p.ctrl.seq, request, selector, unit, len, data])
    })
}

/// The payload of control request `seq`, a SET_CUR of `out.len()` bytes.
/// `-EINVAL` for another length and for a request that does not wait any more.
pub(crate) fn ctrl_data(
    owner: u64,
    token: u64,
    node: u32,
    seq: u32,
    out: &mut [u8],
) -> Result<(), i32> {
    owned(owner, token, node, |p| {
        if !p.ctrl.pending || p.ctrl.seq != seq || p.ctrl.data.len() != out.len() {
            return Err(EINVAL);
        }
        out.copy_from_slice(&p.ctrl.data);
        Ok(())
    })
}

/// The module's answer to control request `seq`: 0 with the bytes a GET
/// read (at most [`CTRL_MAX`]), or a negative errno. `-EINVAL` for a stale
/// or unknown sequence number, a positive status or too many bytes.
pub(crate) fn ctrl_done(
    owner: u64,
    token: u64,
    node: u32,
    seq: u32,
    status: i32,
    data: &[u8],
) -> i32 {
    owned(owner, token, node, |p| {
        if status > 0 || data.len() > CTRL_MAX || !p.ctrl.pending || p.ctrl.seq != seq {
            return Err(EINVAL);
        }
        p.ctrl.pending = false;
        p.ctrl.expires = None;
        if p.ctrl.answers.len() >= CTRL_ANSWERS {
            p.ctrl.answers.pop_front();
        }
        p.ctrl.answers.push_back((seq, status, data.to_vec()));
        Ok(())
    })
    .err()
    .unwrap_or(0)
}

/// Why a relayed control request failed.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum RelayError {
    /// The relay itself failed: the node is gone, the module could not be
    /// entered, or it never answered. Further requests would fail the same
    /// way. Carries the positive errno.
    Relay(i64),
    /// The module answered with this (positive) errno: the camera refused
    /// or timed out this one transfer.
    Device(i64),
}

/// Relay one class request to the module that owns `node`, a SET_CUR of `data`
/// or a GET of `len` bytes, and wait for its answer: the bytes read (empty for
/// SET_CUR), or why it failed.
async fn relay(
    node: u32,
    request: u8,
    selector: u8,
    unit: u16,
    len: usize,
    data: &[u8],
) -> Result<Vec<u8>, RelayError> {
    let gone = RelayError::Relay(i64::from(-ENODEV));
    let deadline = narf_time::Deadline::after_ns(CTRL_TIMEOUT_NS);
    // One request at a time per node: wait for the channel to be free, and for
    // the camera to be reached at all.
    let (owner, event, seq) = loop {
        {
            let mut ports = PORTS.lock();
            let Some(port) = ports.iter_mut().find(|p| p.node == node) else {
                return Err(gone);
            };
            // A request whose waiter gave up and that the module never
            // answered stops holding the channel once it expires.
            let stale = port.ctrl.expires.is_some_and(|d| d.expired());
            if !port.opening && (!port.ctrl.pending || stale) {
                let seq = port.ctrl.seq.wrapping_add(1).max(1);
                port.ctrl.seq = seq;
                port.ctrl.words = [
                    u32::from(request),
                    u32::from(selector),
                    u32::from(unit),
                    len as u32,
                ];
                // Made under the lock, so it is shared memory.
                port.ctrl.data = data.to_vec();
                port.ctrl.pending = true;
                port.ctrl.expires = Some(narf_time::Deadline::after_ns(CTRL_TIMEOUT_NS));
                break (port.owner, port.event, seq);
            }
        }
        if deadline.expired() {
            return Err(RelayError::Relay(i64::from(-ETIMEDOUT)));
        }
        narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await;
    };
    if let Some(callback) = event.callback {
        if module_usb::call_module_usb_callback(owner, callback, event.cookie) == ENODEV {
            abandon_ctrl(node, seq);
            return Err(gone);
        }
    }
    loop {
        let state = {
            let mut ports = PORTS.lock();
            match ports.iter_mut().find(|p| p.node == node) {
                None => Some(Err(gone)),
                Some(p) => {
                    let mine = p.ctrl.answers.iter().position(|a| a.0 == seq);
                    match mine.and_then(|i| p.ctrl.answers.remove(i)) {
                        Some((_, status, bytes)) => Some(if status == 0 {
                            Ok(bytes)
                        } else {
                            Err(RelayError::Device(i64::from(-status)))
                        }),
                        None if deadline.expired() => {
                            if p.ctrl.pending && p.ctrl.seq == seq {
                                p.ctrl.pending = false;
                                p.ctrl.expires = None;
                            }
                            Some(Err(RelayError::Relay(i64::from(-ETIMEDOUT))))
                        }
                        None => None,
                    }
                }
            }
        };
        match state {
            Some(Ok(answer)) => return Ok(answer),
            Some(Err(error)) => return Err(error),
            None => narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await,
        }
    }
}

/// Withdraw control request `seq` that the module could not be told about.
fn abandon_ctrl(node: u32, seq: u32) {
    if let Some(p) = PORTS.lock().iter_mut().find(|p| p.node == node) {
        if p.ctrl.pending && p.ctrl.seq == seq {
            p.ctrl.pending = false;
            p.ctrl.expires = None;
        }
    }
}

/// The camera's EP0 as seen through a module node's relay.
struct RelayPipe {
    node: u32,
    /// The relay itself failed (the module stopped answering, or the node
    /// is gone): fail the rest of this pipe's requests at once instead of
    /// waiting out a timeout for each. A transfer the camera refuses does
    /// not count: the next control may well work.
    dead: AtomicBool,
}

impl RelayPipe {
    fn new(node: u32) -> Self {
        RelayPipe {
            node,
            dead: AtomicBool::new(false),
        }
    }

    async fn relay(
        &self,
        request: u8,
        selector: u8,
        unit: u16,
        len: usize,
        data: &[u8],
    ) -> Result<Vec<u8>, i64> {
        if self.dead.load(Ordering::Relaxed) {
            return Err(i64::from(-ETIMEDOUT));
        }
        relay(self.node, request, selector, unit, len, data)
            .await
            .map_err(|e| match e {
                RelayError::Relay(errno) => {
                    self.dead.store(true, Ordering::Relaxed);
                    errno
                }
                RelayError::Device(errno) => errno,
            })
    }
}

impl crate::uvc_ctrl::UvcControlPipe for RelayPipe {
    async fn get(&self, request: u8, selector: u8, unit: u8, buf: &mut [u8]) -> Result<usize, i64> {
        let len = buf.len();
        if len > CTRL_MAX {
            return Err(i64::from(-EINVAL));
        }
        let answer = self.relay(request, selector, u16::from(unit), len, &[]);
        let bytes = answer.await?;
        let n = bytes.len().min(len);
        buf[..n].copy_from_slice(&bytes[..n]);
        Ok(n)
    }

    async fn set(&self, selector: u8, unit: u8, data: &[u8]) -> Result<(), i64> {
        if data.len() > CTRL_MAX {
            return Err(i64::from(-EINVAL));
        }
        let request = narf_drivers_video::uvc::control::SET_CUR;
        let answer = self.relay(request, selector, u16::from(unit), data.len(), data);
        answer.await.map(|_| ())
    }

    async fn refusal(&self) -> Result<u8, i64> {
        use narf_drivers_video::uvc::control::{GET_CUR, VC_REQUEST_ERROR_CODE_CONTROL};
        let answer = self.relay(GET_CUR, VC_REQUEST_ERROR_CODE_CONTROL, VC_INTERFACE, 1, &[]);
        match answer.await?[..] {
            [code] => Ok(code),
            _ => Err(i64::from(-EPIPE)),
        }
    }
}

/// The bound control `id` on `node`: `(control, len, pu_unit, ct_unit)`.
fn bound_control(node: usize, id: u32) -> Result<(ControlId, u8, u8, u8), i64> {
    let ports = PORTS.lock();
    let port = ports
        .iter()
        .find(|p| p.node as usize == node)
        .ok_or(i64::from(-ENODEV))?;
    let &(control, len) = port
        .controls
        .iter()
        .find(|(control, _)| control.v4l2_id() == id)
        .ok_or(i64::from(-ENODEV))?;
    Ok((control, len, port.pu_unit_id, port.ct_unit_id))
}

/// The Extension Units of the camera of `/dev/video<node>`.
#[derive(Debug)]
struct CameraUnits {
    node: u32,
    units: Vec<ExtensionUnit>,
}

impl ExtensionUnits for CameraUnits {
    fn units(&self) -> Vec<ExtensionUnit> {
        self.units.clone()
    }

    fn query(&self, request: u8, unit: u8, selector: u8, data: Vec<u8>) -> UnitHookFuture {
        let pipe = RelayPipe::new(self.node);
        Box::pin(async move { crate::uvc_xu::query(&pipe, request, unit, selector, data).await })
    }
}

fn control_get(node: usize, id: u32) -> ControlHookFuture {
    Box::pin(async move {
        let (control, len, pu, ct) = bound_control(node, id)?;
        let pipe = RelayPipe::new(node as u32);
        crate::uvc_ctrl::get_value(&pipe, control, len, pu, ct).await
    })
}

fn control_set(node: usize, values: Vec<(u32, i32)>, commit: bool) -> SetHookFuture {
    Box::pin(async move {
        let (bound, units) = bound_controls(node).ok_or((i64::from(-ENODEV), 0))?;
        let pipe = RelayPipe::new(node as u32);
        crate::uvc_ctrl::set_values(&pipe, &bound, units, &values, commit).await
    })
}

fn probe(node: usize, wish: VsProbeCommit) -> ProbeHookFuture {
    Box::pin(async move {
        let streaming = streaming_of(node)?;
        streaming.probe(&RelayPipe::new(node as u32), wish).await
    })
}

fn start(node: usize, control: VsProbeCommit) -> StreamHookFuture {
    Box::pin(async move {
        let streaming = streaming_of(node)?;
        let pipe = RelayPipe::new(node as u32);
        streaming.commit(&pipe, &control).await?;
        let config =
            DecoderConfig::for_stream(&streaming.formats, &control, streaming.bandwidth.quirks);
        // A frame of any other length goes as far as the buffers.
        let (op, frame) = match config.frame_bytes {
            Some(bytes) => (VIDEO_OP_START | VIDEO_START_FIXED, bytes),
            None => {
                let device = devfs_bridge::get_device(node);
                let longest = device.map_or(0, |device| device.lock().longest_buffer());
                let bounds = config.within(longest).bounds;
                (VIDEO_OP_START, bounds.max_frame_size)
            }
        };
        ask(node, op | config.quirks, [config.max_payload, frame]).await
    })
}

fn stop(node: usize) -> StreamHookFuture {
    Box::pin(ask(node, VIDEO_OP_STOP, [0; 2]))
}

/// Post one request to the module that owns `node` and wait for its answer.
/// `Err` carries the positive errno the ioctl fails with.
async fn ask(node: usize, op: u32, stream: [u32; 2]) -> Result<(), i64> {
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
        port.stream = stream;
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
pub fn __start_for_test(node: u32, control: VsProbeCommit) -> StreamHookFuture {
    start(node as usize, control)
}

#[doc(hidden)]
/// Test-only: publish a module-style node whose port runs no module
/// callback, so a test can play the module's side of the relays itself
/// (owner and token 0).
pub fn __register_for_test() -> u32 {
    let node = devfs_bridge::register_video("relay test camera");
    devfs_bridge::set_controls(node, Vec::new());
    devfs_bridge::set_stream_ops(node, MODULE_STREAM_OPS);
    devfs_bridge::set_control_ops(node, MODULE_CONTROL_OPS);
    let node = node as u32;
    push_port(
        node,
        0,
        0,
        Completion {
            callback: None,
            cookie: 0,
        },
        StreamingInterface {
            formats: Vec::new(),
            uvc_version: 0x0100,
            bandwidth: Bandwidth::default(),
        },
        false,
    );
    node
}

#[doc(hidden)]
/// Test-only: the control query a registration spawns, for a node made by
/// [`__register_for_test`].
pub async fn __install_controls_for_test(
    node: u32,
    pu_unit_id: u8,
    pu_bitmap: u32,
    ct_unit_id: u8,
    ct_bitmap: u32,
) {
    install_controls(node, pu_unit_id, pu_bitmap, ct_unit_id, ct_bitmap).await;
}

#[doc(hidden)]
/// Test-only: a request to an Extension Unit of a node made by
/// [`__register_for_test`].
pub async fn __unit_query_for_test(
    node: u32,
    request: u8,
    unit: u8,
    selector: u8,
    data: Vec<u8>,
) -> Result<Vec<u8>, i64> {
    let pipe = RelayPipe::new(node);
    crate::uvc_xu::query(&pipe, request, unit, selector, data).await
}

#[doc(hidden)]
/// Test-only: withdraw a node made by [`__register_for_test`].
pub fn __retire_for_test(node: u32) {
    retire(0, 0, node);
}

#[cfg(feature = "kernel-test")]
mod tests {
    use super::*;
    use core::future::Future;
    use core::task::{Context, Waker};
    use narf_kernel_test::{kernel_test_in, TestResult};

    /// No request goes to the module while the kernel has the camera's slot for the
    /// status endpoint. Afterwards the listener finds the node and its controls.
    fn smoke_module_video_status_endpoint_goes_first() -> TestResult {
        let node = __register_for_test();
        if let Some(port) = PORTS.lock().iter_mut().find(|p| p.node == node) {
            port.opening = true;
            port.pu_unit_id = 2;
            port.controls = alloc::vec![(ControlId::Brightness, 2)];
        }
        let ask = relay(node, 0x81, 2, 2, 2, &[]);
        let mut ask = core::pin::pin!(ask);
        let mut cx = Context::from_waker(Waker::noop());
        let _ = ask.as_mut().poll(&mut cx);
        let early = ctrl_request(0, 0, node);
        opened(node);
        let deadline = narf_time::Deadline::after_ms(500);
        while ctrl_request(0, 0, node).is_err() && !deadline.expired() {
            let _ = ask.as_mut().poll(&mut cx);
        }
        let late = ctrl_request(0, 0, node).map(|request| request[1]);
        let nodes = nodes_of(0, 0);
        let bound = bound_controls(node as usize);
        retire(0, 0, node);
        if early != Err(EAGAIN) || late != Ok(0x81) {
            return TestResult::Fail("a request should wait for the status endpoint");
        }
        if !nodes.is_some_and(|nodes| nodes.contains(&(node as usize)))
            || bound != Some((alloc::vec![(ControlId::Brightness, 2)], (2, 0)))
        {
            return TestResult::Fail("the listener should find the node");
        }
        if bound_controls(node as usize).is_some() {
            return TestResult::Fail("a node that is gone has no controls");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/module-datapath",
        smoke_module_video_status_endpoint_goes_first
    );
}
