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
//! * **Nodes.** A device has a node for each stream of each of its cameras, which
//!   the module registers one by one. The kernel finds out which camera and which
//!   chain of units a stream belongs to (`uvc::topology`).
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
//!   endpoint before it has the module carry the first request. The button of the
//!   camera is an input device of the kernel ([`crate::uvc_button`]).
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
use narf_drivers_video::devfs_bridge::{self, VideoDevice};
use narf_drivers_video::uvc::commit::VsProbeCommit;
use narf_drivers_video::uvc::decode::DecoderConfig;
use narf_drivers_video::uvc::negotiate::{Bandwidth, Link};
use narf_drivers_video::uvc::quirks;
use narf_drivers_video::uvc::topology;
use narf_drivers_video::v4l2_ioctl::{
    ExtensionUnit, ExtensionUnits, ProbeHookFuture, StreamHookFuture, StreamOps, UnitHookFuture,
};
use narf_lib::sync::{with_shared_alloc, IrqSafeSpinLock, SharedRegistryLock};

use crate::device::USBDevice;
use crate::uvc_button::Button;
use crate::uvc_ctrl::ControlUnit;
use crate::uvc_probe::StreamingInterface;
use crate::xhci::EndpointConfig;

const ENODEV: i32 = -19;
const EINVAL: i32 = -22;
const ENFILE: i32 = -23;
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
/// The bits of [`quirks::DECODING`] and [`Link::BITS`] go with it too.
pub const VIDEO_START_FIXED: u32 = 1 << 8;

/// How long STREAMON/STREAMOFF wait for the module's answer. `SET_INTERFACE`
/// is a control transfer; five seconds is far past any device's answer and
/// still bounds an ioctl whose module never answers.
const ANSWER_TIMEOUT_NS: u64 = 5_000_000_000;

/// How much longer than the camera a module has to answer a control request, in
/// milliseconds. That still bounds a `VIDIOC_G_CTRL` whose module never answers.
const CTRL_MARGIN_MS: u32 = 1_000;

/// When a control request for `unit` that is made now has failed, whatever the module does.
/// `None` if the camera may take as long as it wants, for which the module waits.
fn ctrl_deadline(unit: u16) -> Option<narf_time::Deadline> {
    let limit = crate::uvc_params::request_timeout(unit);
    let limit = (limit != 0).then(|| limit.saturating_add(CTRL_MARGIN_MS));
    limit.map(|limit| narf_time::Deadline::after_ms(u64::from(limit)))
}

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
    /// The VideoControl interface of its camera.
    camera: u8,
    /// Its VideoStreaming interface.
    stream_iface: u8,
    event: Completion,
    /// Sequence number of the latest request; never 0 once one was made.
    seq: u32,
    op: u32,
    /// `dwMaxPayloadTransferSize` and `dwMaxVideoFrameSize` of the stream
    /// that the latest start request asks for.
    stream: [u32; 2],
    /// The latest request still waits for the module's answer.
    pending: bool,
    /// The kernel has the slot for the status endpoints, so that no request can
    /// go to the device yet, from this node or another.
    opening: bool,
    /// What the camera's settings carry beside what its descriptors say.
    link: Link,
    /// `(seq, status)` of the latest answer.
    answer: Option<(u32, i32)>,
    /// The control relay.
    ctrl: CtrlChannel,
    /// What the PROBE and COMMIT controls depend on.
    streaming: Arc<StreamingInterface>,
}

/// Modules register ports and answer their requests, ioctls post them: what the
/// ports hold is shared memory.
static PORTS: SharedRegistryLock<Vec<Port>> = SharedRegistryLock::new(Vec::new());

static MODULE_STREAM_OPS: StreamOps = StreamOps { probe, start, stop };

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
    /// `idVendor` and `idProduct`.
    pub(crate) ids: (u16, u16),
    pub(crate) high_speed: bool,
    pub(crate) link: Link,
}

/// Publish `/dev/video<N>` for the streaming interface `vs_iface` of a
/// module-driven device whose configuration descriptor is `config`, with the
/// controls of its chain. `-EINVAL` when `vs_iface` is not one that a camera of
/// the device streams from ([`topology::cameras`]) or its descriptors advertise no
/// format the V4L2 layer maps, `-ENFILE` when no node has a number left.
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
    let mut cameras = topology::cameras(config);
    let removed = quirks::prune_controls(device.ids, &mut cameras);
    let find = |camera: &topology::Camera| {
        let mut streams = camera.streams.iter();
        streams.position(|stream| stream.interface == vs_iface)
    };
    let mut places = cameras.iter();
    let (camera, stream) = places
        .find_map(|camera| Some((camera, &camera.streams[find(camera)?])))
        .ok_or(EINVAL)?;
    // The port keeps these.
    let stream_formats = with_shared_alloc(|| {
        let mut formats =
            narf_drivers_video::uvc::parse_streaming_descriptors(&stream.descriptors)?;
        quirks::correct_formats(device.known, &mut formats);
        Ok::<_, narf_drivers_video::uvc::StreamingError>(formats)
    })
    .map_err(|_| EINVAL)?;
    let formats =
        with_shared_alloc(|| narf_drivers_video::v4l2_ioctl::uvc_to_v4l2_formats(&stream_formats));
    // No silent fallback to the default table: a node advertising formats
    // the camera cannot stream would only fail later, at STREAMON.
    if formats.is_empty() {
        return Err(EINVAL);
    }
    let control_units = crate::uvc::control_units(&stream.chain);
    let query = control_units.iter().any(|unit| unit.controls != 0);
    let endpoints = crate::uvc::find_video_streaming_endpoints(config, device.link);
    let header = crate::uvc::VcHeader::parse(&camera.descriptors);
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
    let control = camera.control;
    // Another stream of the same chain has the controls for both.
    let (first, other) = {
        let ports = PORTS.lock();
        let mut own = ports
            .iter()
            .filter(|port| (port.owner, port.token, port.camera) == (owner, token, control));
        let other = own.clone().next().map(|port| port.node as usize);
        let first = own.find(|port| {
            let mut streams = camera.streams.iter();
            streams.any(|s| s.interface == port.stream_iface && s.chain == stream.chain)
        });
        (first.map(|port| port.node as usize), other)
    };
    let query = query && first.is_none();
    let mut info = crate::uvc_names::describe(
        device.place,
        config,
        camera,
        (vs_iface, &stream.chain),
        device.known.quirks,
    );
    info.chain_of = first;
    info.camera_of = other;
    let node = devfs_bridge::register_camera(info, formats, None);
    // Its number is of this camera until the task below is done with it.
    let held = devfs_bridge::get_device(node).ok_or(ENFILE)?;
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
    let node = node as u32;
    let (quirks, high_speed, d4xx) = (device.known.quirks, device.high_speed, device.d4xx);
    let endpoint = |camera: &topology::Camera| {
        crate::uvc_status::endpoint(config, camera.control, quirks, high_speed)
    };
    // With the first node come the status endpoints of all cameras of the device,
    // and with the first node of each camera who listens there.
    let (first, alone) = {
        let ports = PORTS.lock();
        let mut own = ports
            .iter()
            .filter(|p| (p.owner, p.token) == (owner, token));
        let first = own.clone().next().is_none();
        (first, own.all(|p| p.camera != control))
    };
    let all: Vec<EndpointConfig> = if first && device.usb.is_some() {
        cameras.iter().filter_map(endpoint).collect()
    } else {
        Vec::new()
    };
    let status = device.usb.clone().zip(endpoint(camera).filter(|_| alone));
    let button = status
        .as_ref()
        .and_then(|_| Button::of(device.place, config, control));
    if alone {
        crate::uvc_names::tell_removed(&removed, control);
    }
    push_port(Port {
        camera: control,
        stream_iface: vs_iface,
        opening: !all.is_empty(),
        link: device.link,
        ..Port::new(node, owner, token, event, streaming)
    });
    if has_all_nodes(camera, &nodes_of(owner, token, control).unwrap_or_default()) {
        narf_drivers_video::uvc_dbg!(Probe, "UVC device initialized");
    }
    // Ioctls ask them.
    let own_units = crate::uvc_xu::units(&camera.descriptors);
    let units = with_shared_alloc(|| {
        let units = crate::uvc_xu::units(&stream.chain);
        Arc::new(CameraUnits { node, units })
    });
    devfs_bridge::set_extension_units(node as usize, units);
    narf_scheduler::spawn(async move {
        if let Some(device) = &device.usb {
            for endpoint in all {
                crate::uvc_status::configure(device, endpoint).await;
            }
        }
        opened(node);
        if let Some((device, endpoint)) = status {
            while is_opening(&PORTS.lock(), owner, token) {
                narf_time::sleep_ms(1).await;
            }
            let camera = crate::uvc_status::ModuleCamera {
                owner,
                token,
                control,
                device,
            };
            narf_scheduler::spawn(crate::uvc_status::listen(camera, endpoint, button));
        }
        let pipe = RelayPipe::new(node);
        let msxu = crate::uvc_xu::has_msxu_metadata(&pipe, &own_units).await;
        crate::uvc_xu::add_metadata_formats(node as usize, d4xx, msxu);
        narf_drivers_video::v4l2_ioctl::map_standard(node as usize, device.ids).await;
        if query {
            install_controls(node, device.ids, &control_units).await;
        }
        start_from_defaults(node).await;
        drop(held);
    });
    Ok(node)
}

/// Whether `nodes` are those of all streams of `camera` that a driver gives one, which are
/// those with a format.
fn has_all_nodes(camera: &topology::Camera, nodes: &[usize]) -> bool {
    let formats = |stream: &&topology::Stream| {
        let formats = narf_drivers_video::uvc::parse_streaming_descriptors(&stream.descriptors);
        formats.is_ok_and(|formats| !formats.is_empty())
    };
    camera.streams.iter().filter(formats).count() == nodes.len()
}

/// Requests can go to the camera of `node` from now on.
fn opened(node: u32) {
    if let Some(port) = PORTS.lock().iter_mut().find(|p| p.node == node) {
        port.opening = false;
    }
}

/// Whether the kernel still configures the status endpoints of the device that
/// module `owner` was offered as `token`.
fn is_opening(ports: &[Port], owner: u64, token: u64) -> bool {
    let mut own = ports.iter().filter(|p| p.opening);
    own.any(|p| (p.owner, p.token) == (owner, token))
}

/// The nodes of the camera with VideoControl interface `camera` of the device that
/// module `owner` was offered as `token`; `None` once there are none.
pub(crate) fn nodes_of(owner: u64, token: u64, camera: u8) -> Option<Vec<usize>> {
    let ports = PORTS.lock();
    let own = ports
        .iter()
        .filter(|p| (p.owner, p.token, p.camera) == (owner, token, camera));
    let nodes: Vec<usize> = own.map(|p| p.node as usize).collect();
    (!nodes.is_empty()).then_some(nodes)
}

impl Port {
    fn new(
        node: u32,
        owner: u64,
        token: u64,
        event: Completion,
        streaming: StreamingInterface,
    ) -> Self {
        Port {
            node,
            owner,
            token,
            camera: 0,
            stream_iface: 0,
            event,
            seq: 0,
            op: 0,
            stream: [0; 2],
            pending: false,
            opening: false,
            link: Link::default(),
            answer: None,
            ctrl: CtrlChannel::default(),
            streaming: with_shared_alloc(|| Arc::new(streaming)),
        }
    }
}

fn push_port(port: Port) {
    PORTS.lock().push(port);
}

/// Query the controls of the camera's `units` through the relay and install them on the
/// node.
async fn install_controls(node: u32, ids: (u16, u16), units: &[ControlUnit]) {
    let Ok(streaming) = streaming_of(node as usize) else {
        return; // withdrawn
    };
    let pipe = RelayPipe::new(node);
    let version = streaming.uvc_version;
    let controls = crate::uvc_ctrl::query_controls(&pipe, version, ids, units).await;
    if let Some(path) = devfs_bridge::path_of(node as usize) {
        crate::uvc_ctrl::tell_controls(&path, units, &controls);
    }
    devfs_bridge::set_controls(node as usize, controls);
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
        // Such a camera is of no use, and gets no node at all (`uvc_probe`).
        let place = {
            let ports = PORTS.lock();
            let port = ports.iter().find(|p| p.node == node);
            port.map(|p| (p.owner, p.token, p.camera))
        };
        let Some((owner, token, camera)) = place else {
            return; // withdrawn
        };
        for node in nodes_of(owner, token, camera).unwrap_or_default() {
            retire(owner, token, node as u32);
        }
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
    let own = |p: &Port| (p.owner, p.token, p.node) == (owner, token, node);
    let there = {
        let mut ports = PORTS.lock();
        let there = ports.iter().any(own);
        ports.retain(|p| !own(p));
        there
    };
    // One that was withdrawn before may have given its number to another.
    if there {
        devfs_bridge::unregister_video(node as usize);
    }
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

/// The device of `node`. As long as it is held, no other gets its number.
fn own_device(owner: u64, token: u64, node: u32) -> Result<Arc<IrqSafeSpinLock<VideoDevice>>, i32> {
    let dev = devfs_bridge::get_device(node as usize).ok_or(ENODEV)?;
    // From here on the number stays with it, so that the port is its port.
    owned(owner, token, node, |_| Ok(dev))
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
    let dev = match own_device(owner, token, node) {
        Ok(dev) => dev,
        Err(e) => return e,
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
    let _held = match own_device(owner, token, node) {
        Ok(dev) => dev,
        Err(e) => return e,
    };
    narf_drivers_video::v4l2_ioctl::deliver_header(node as usize, header, usb_frame, when);
    0
}

/// One line of the module about the camera behind the node, for the log.
pub(crate) fn log(owner: u64, token: u64, node: u32, named: bool, line: &str) -> i32 {
    match own_device(owner, token, node) {
        Ok(dev) => narf_drivers_video::trace::say_of(&dev, named, format_args!("{line}")),
        Err(e) => return e,
    }
    0
}

/// What the stream of the node has come to, for its file `stats`.
pub(crate) fn stats(
    owner: u64,
    token: u64,
    node: u32,
    words: &[u32; module_usb::VIDEO_STATS],
) -> i32 {
    let totals = narf_drivers_video::uvc::messages::Totals::from_words(*words);
    match own_device(owner, token, node) {
        Ok(_held) => narf_drivers_video::stream_stats::count(node as usize, &totals),
        Err(e) => return e,
    }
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
    let deadline = ctrl_deadline(unit);
    let is_over = |deadline: Option<narf_time::Deadline>| deadline.is_some_and(|d| d.expired());
    // One request at a time per node: wait for the channel to be free, and for
    // the device to be reached at all.
    let (owner, event, seq) = loop {
        {
            let mut ports = PORTS.lock();
            let place = ports.iter().find(|p| p.node == node);
            let place = place.map(|p| (p.owner, p.token));
            let opening = place.is_some_and(|(owner, token)| is_opening(&ports, owner, token));
            let Some(port) = ports.iter_mut().find(|p| p.node == node) else {
                return Err(gone);
            };
            // A request whose waiter gave up and that the module never
            // answered stops holding the channel once it expires.
            let stale = port.ctrl.expires.is_some_and(|d| d.expired());
            if !opening && (!port.ctrl.pending || stale) {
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
                port.ctrl.expires = ctrl_deadline(unit);
                break (port.owner, port.event, seq);
            }
        }
        if is_over(deadline) {
            return Err(RelayError::Relay(i64::from(-ETIMEDOUT)));
        }
        narf_time::sleep_cycles(narf_time::ns_to_cycles(1_000_000)).await;
    };
    // The wait for the requests before it is not the camera's.
    let deadline = ctrl_deadline(unit);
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
                        None if is_over(deadline) => {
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
            [code] => {
                narf_drivers_video::uvc_dbg!(Control, "Control error {code}");
                Ok(code)
            }
            _ => Err(i64::from(-EPIPE)),
        }
    }
}

/// The units of the camera of `/dev/video<node>`.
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
        narf_drivers_video::stream_stats::start(node);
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
        // The module chooses the setting that carries it.
        let link = link_of(node).ok_or(i64::from(-ENODEV))?.bits();
        ask(node, op | config.quirks | link, [config.max_payload, frame]).await
    })
}

/// What the settings of the camera of `node` carry beside what its descriptors say.
fn link_of(node: usize) -> Option<Link> {
    let ports = PORTS.lock();
    let port = ports.iter().find(|p| p.node as usize == node)?;
    Some(port.link)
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
    let node = node as u32;
    let event = Completion {
        callback: None,
        cookie: 0,
    };
    let streaming = StreamingInterface {
        formats: Vec::new(),
        uvc_version: 0x0100,
        bandwidth: Bandwidth::default(),
    };
    push_port(Port::new(node, 0, 0, event, streaming));
    let units = Arc::new(CameraUnits {
        node,
        units: Vec::new(),
    });
    devfs_bridge::set_extension_units(node as usize, units);
    node
}

#[doc(hidden)]
/// Test-only: the control query a registration spawns, for a node made by
/// [`__register_for_test`].
pub async fn __install_controls_for_test(node: u32, units: &[ControlUnit]) {
    install_controls(node, (0, 0), units).await;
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

    /// No request goes to the module while the kernel has the device's slot for the
    /// status endpoints, whichever node it comes from. Afterwards the listener
    /// finds the nodes of its camera.
    fn smoke_module_video_status_endpoint_goes_first() -> TestResult {
        let first = __register_for_test();
        let node = __register_for_test();
        if let Some(port) = PORTS.lock().iter_mut().find(|p| p.node == first) {
            port.opening = true;
            port.camera = 3;
        }
        let ask = relay(node, 0x81, 2, 2, 2, &[]);
        let mut ask = core::pin::pin!(ask);
        let mut cx = Context::from_waker(Waker::noop());
        let _ = ask.as_mut().poll(&mut cx);
        let early = ctrl_request(0, 0, node);
        opened(first);
        let deadline = narf_time::Deadline::after_ms(500);
        while ctrl_request(0, 0, node).is_err() && !deadline.expired() {
            let _ = ask.as_mut().poll(&mut cx);
        }
        let late = ctrl_request(0, 0, node).map(|request| request[1]);
        let nodes = nodes_of(0, 0, 0);
        let others = nodes_of(0, 0, 3);
        retire(0, 0, node);
        retire(0, 0, first);
        if early != Err(EAGAIN) || late != Ok(0x81) {
            return TestResult::Fail("a request should wait for the status endpoint");
        }
        let (node, first) = (node as usize, first as usize);
        if !nodes.is_some_and(|nodes| nodes.contains(&node) && !nodes.contains(&first))
            || others != Some(alloc::vec![first])
        {
            return TestResult::Fail("the listener should find the node");
        }
        TestResult::Pass
    }
    kernel_test_in!(
        "drivers/usb/module-datapath",
        smoke_module_video_status_endpoint_goes_first
    );
}
